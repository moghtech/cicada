package client

// Entity types mirroring `cicada_client::entities`.

type Filesystem struct {
	Id            string  `json:"id"`
	Name          string  `json:"name"`
	Checkpointing string  `json:"checkpointing"`
	Interpolation string  `json:"interpolation"`
	EncryptionKey *string `json:"encryption_key"`
	// Nodes still encrypted under a key other than EncryptionKey:
	// nonzero marks an unfinished / failed key rotation.
	UnrotatedNodes int64 `json:"unrotated_nodes"`
	// The git source: `Provider` + `Repo` are set together;
	// nil `Provider` means a local (hand-managed) filesystem.
	Provider *string `json:"provider"`
	Repo     *string `json:"repo"`
	// The provider endpoint joined with Repo. Derived, read-only;
	// nil for local filesystems.
	Link    *string `json:"link"`
	GitRef  *string `json:"git_ref"`
	Subpath string  `json:"subpath"`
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
	// The git blob the node's data was synced from, when the
	// filesystem is populated by a filesystem provider.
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
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type Policy struct {
	Id          string   `json:"id"`
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	Groups      []string `json:"groups"`
	Filesystems []string `json:"filesystems"`
	// The current names of Filesystems / Environments, index aligned
	// with them. Resolved when read (so they follow renames) and
	// ignored on write; exposed on the data sources only.
	FilesystemNames  []string `json:"filesystem_names"`
	AllFilesystems   bool     `json:"all_filesystems"`
	Environments     []string `json:"environments"`
	EnvironmentNames []string `json:"environment_names"`
	AllEnvironments  bool     `json:"all_environments"`
	FilesystemWrite  bool     `json:"filesystem_write"`
	SecretWrite      bool     `json:"secret_write"`
	CreatedAt        string   `json:"created_at"`
	UpdatedAt        string   `json:"updated_at"`
}

// One of a device's public keys, any of which authenticates it.
type DevicePublicKey struct {
	PublicKey string `json:"public_key"`
	CreatedAt string `json:"created_at"`
	// When the key stops authenticating (CreatedAt plus the device's
	// KeyMaxAgeSecs), or nil when the device's keys never expire.
	ExpiresAt *string `json:"expires_at"`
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
	// Liveness of the device's websocket to Core. Live state, not
	// persisted; excluded from the Terraform resource model.
	Connected        bool    `json:"connected"`
	PeripheryVersion *string `json:"periphery_version"`
	LastSeenAt       *string `json:"last_seen_at"`
	CreatedAt        string  `json:"created_at"`
	UpdatedAt        string  `json:"updated_at"`
}

type EncryptionKey struct {
	Id     string  `json:"id"`
	Name   string  `json:"name"`
	Kind   string  `json:"kind"`
	Cipher string  `json:"cipher"`
	Path   *string `json:"path"`
	// External kind: the key provider holding the KMS connection.
	Provider    *string `json:"provider"`
	KeyId       *string `json:"key_id"`
	Initialized *bool   `json:"initialized"`
	Default     bool    `json:"default"`
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type KeyProvider struct {
	Id           string  `json:"id"`
	Name         string  `json:"name"`
	Kind         string  `json:"kind"`
	Endpoint     string  `json:"endpoint"`
	AuthEndpoint *string `json:"auth_endpoint"`
	KmsId        *string `json:"kms_id"`
	CredentialId *string `json:"credential_id"`
	// The inline credential is write-only: the API only reports
	// whether one is stored, and the bootstrap key wrapping it.
	CredentialSet      bool    `json:"credential_set"`
	EncryptionKey      *string `json:"encryption_key"`
	TokenPath          *string `json:"token_path"`
	CertificatePath    *string `json:"certificate_path"`
	CertificateKeyPath *string `json:"certificate_key_path"`
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type SecretProvider struct {
	Id           string  `json:"id"`
	Name         string  `json:"name"`
	Kind         string  `json:"kind"`
	Endpoint     string  `json:"endpoint"`
	AuthEndpoint *string `json:"auth_endpoint"`
	CredentialId *string `json:"credential_id"`
	// The inline credential is write-only: the API only reports
	// whether one is stored, and the key it is encrypted under.
	CredentialSet bool    `json:"credential_set"`
	EncryptionKey *string `json:"encryption_key"`
	TokenPath     *string `json:"token_path"`
	CacheTtlSecs  int64   `json:"cache_ttl_secs"`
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

type FilesystemProvider struct {
	Id               string `json:"id"`
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Endpoint         string `json:"endpoint"`
	PollIntervalSecs int64  `json:"poll_interval_secs"`
	// The inline credential is write-only: the API only reports
	// whether one is stored, and the key it is encrypted under.
	CredentialSet bool    `json:"credential_set"`
	EncryptionKey *string `json:"encryption_key"`
	TokenPath     *string `json:"token_path"`
	LastSync      *string `json:"last_sync"`
	// Archive timestamp: non-nil marks a soft-deleted record
	// (Cicada archives before delete).
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type OnboardingKey struct {
	Id                  string   `json:"id"`
	Name                string   `json:"name"`
	PublicKey           string   `json:"public_key"`
	Enabled             bool     `json:"enabled"`
	Groups              []string `json:"groups"`
	DeviceKeyMaxAgeSecs int64    `json:"device_key_max_age_secs"`
	ExpiresAt           *string  `json:"expires_at"`
	CidrWhitelist       []string `json:"cidr_whitelist"`
	CreatedAt           string   `json:"created_at"`
	UpdatedAt           string   `json:"updated_at"`
}

type CreateOnboardingKeyResponse struct {
	PrivateKey string        `json:"private_key"`
	Created    OnboardingKey `json:"created"`
}

type User struct {
	Id            string   `json:"id"`
	Username      string   `json:"username"`
	Avatar        string   `json:"avatar"`
	Enabled       bool     `json:"enabled"`
	Groups        []string `json:"groups"`
	Admin         bool     `json:"admin"`
	SuperAdmin    bool     `json:"super_admin"`
	CidrWhitelist []string `json:"cidr_whitelist"`
	CreatedAt     string   `json:"created_at"`
	UpdatedAt     string   `json:"updated_at"`
}

type Environment struct {
	Id            string  `json:"id"`
	Name          string  `json:"name"`
	Description   string  `json:"description"`
	EncryptionKey *string `json:"encryption_key"`
	// Secrets still encrypted under a key other than EncryptionKey:
	// nonzero marks an unfinished / failed key rotation.
	UnrotatedSecrets int64 `json:"unrotated_secrets"`
	Read             bool  `json:"read"`
	Write            bool  `json:"write"`
	// Archive timestamp: non-nil marks a soft-deleted record. Only
	// seen on write read-backs: GetEnvironment 404s archived records.
	Archived  *string `json:"archived"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type Version struct {
	Version string `json:"version"`
}

// EnvFile is the response of GetEnvironmentEnvFile: an environment's
// local secrets rendered in .env syntax.
type EnvFile struct {
	EnvFile string `json:"env_file"`
}

// EnvFileChanges is the response of UpdateEnvironmentEnvFile: the
// secret names each part of the bulk edit touched.
type EnvFileChanges struct {
	Created   []string `json:"created"`
	Updated   []string `json:"updated"`
	Deleted   []string `json:"deleted"`
	Unchanged []string `json:"unchanged"`
}

// IsArchived reports whether the record is soft-deleted (archived
// before delete). Every archivable entity implements it so the
// provider's Read helper treats archived records as gone.
func (e Filesystem) IsArchived() bool         { return e.Archived != nil }
func (e Node) IsArchived() bool               { return e.Archived != nil }
func (e Secret) IsArchived() bool             { return e.Archived != nil }
func (e EncryptionKey) IsArchived() bool      { return e.Archived != nil }
func (e KeyProvider) IsArchived() bool        { return e.Archived != nil }
func (e SecretProvider) IsArchived() bool     { return e.Archived != nil }
func (e FilesystemProvider) IsArchived() bool { return e.Archived != nil }
func (e Environment) IsArchived() bool        { return e.Archived != nil }

// PublicKeyStrings returns the device's public keys as plain strings,
// for the Terraform set attribute.
func (d *Device) PublicKeyStrings() []string {
	keys := make([]string, 0, len(d.PublicKeys))
	for _, key := range d.PublicKeys {
		keys = append(keys, key.PublicKey)
	}
	return keys
}
