package client

// Entity types mirroring `cicada_client::entities`.

type Filesystem struct {
	Id            string  `json:"id"`
	Name          string  `json:"name"`
	Checkpointing string  `json:"checkpointing"`
	Interpolation string  `json:"interpolation"`
	EncryptionKey *string `json:"encryption_key"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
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
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

type Secret struct {
	Id            string  `json:"id"`
	Name          string  `json:"name"`
	Environment   string  `json:"environment"`
	Description   string  `json:"description"`
	EncryptionKey *string `json:"encryption_key"`
	Data          *string `json:"data"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

type Policy struct {
	Id              string   `json:"id"`
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	Groups          []string `json:"groups"`
	Filesystems     []string `json:"filesystems"`
	Environments    []string `json:"environments"`
	FilesystemWrite bool     `json:"filesystem_write"`
	SecretWrite     bool     `json:"secret_write"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

type Device struct {
	Id        string   `json:"id"`
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	Enabled   bool     `json:"enabled"`
	Groups    []string `json:"groups"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

type EncryptionKey struct {
	Id                 string  `json:"id"`
	Name               string  `json:"name"`
	Kind               string  `json:"kind"`
	Path               *string `json:"path"`
	Endpoint           *string `json:"endpoint"`
	AuthEndpoint       *string `json:"auth_endpoint"`
	KmsId              *string `json:"kms_id"`
	KeyId              *string `json:"key_id"`
	TokenPath          *string `json:"token_path"`
	CertificatePath    *string `json:"certificate_path"`
	CertificateKeyPath *string `json:"certificate_key_path"`
	// The inline credential is write-only: the API only reports
	// whether one is stored, and the bootstrap key wrapping it.
	CredentialSet           bool    `json:"credential_set"`
	CredentialEncryptionKey *string `json:"credential_encryption_key"`
	Initialized             *bool   `json:"initialized"`
	CreatedAt               string  `json:"created_at"`
	UpdatedAt               string  `json:"updated_at"`
}

type SecretProvider struct {
	Id           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	Mode         string   `json:"mode"`
	Environments []string `json:"environments"`
	Endpoint     string   `json:"endpoint"`
	AuthEndpoint *string  `json:"auth_endpoint"`
	CredentialId *string  `json:"credential_id"`
	// The inline credential is write-only: the API only reports
	// whether one is stored, and the key it is encrypted under.
	CredentialSet bool    `json:"credential_set"`
	EncryptionKey *string `json:"encryption_key"`
	TokenPath     *string `json:"token_path"`
	Path          string  `json:"path"`
	Field         *string `json:"field"`
	CacheTtlSecs  int64   `json:"cache_ttl_secs"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

type FilesystemClaim struct {
	Filesystem string  `json:"filesystem"`
	Subpath    string  `json:"subpath"`
	GitRef     *string `json:"git_ref"`
	// Sync status, read-only and excluded from the Terraform
	// models (it changes outside Terraform's control).
	SyncedCommit *string `json:"synced_commit,omitempty"`
	LastSync     *string `json:"last_sync,omitempty"`
	LastError    *string `json:"last_error,omitempty"`
}

type FilesystemProvider struct {
	Id               string  `json:"id"`
	Name             string  `json:"name"`
	Kind             string  `json:"kind"`
	Endpoint         string  `json:"endpoint"`
	GitRef           *string `json:"git_ref"`
	PollIntervalSecs int64   `json:"poll_interval_secs"`
	// The inline credential is write-only: the API only reports
	// whether one is stored, and the key it is encrypted under.
	CredentialSet bool              `json:"credential_set"`
	EncryptionKey *string           `json:"encryption_key"`
	TokenPath     *string           `json:"token_path"`
	Filesystems   []FilesystemClaim `json:"filesystems"`
	LastFetch     *string           `json:"last_fetch"`
	LastError     *string           `json:"last_error"`
	CreatedAt     string            `json:"created_at"`
	UpdatedAt     string            `json:"updated_at"`
}

type OnboardingKey struct {
	Id        string   `json:"id"`
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	Enabled   bool     `json:"enabled"`
	Groups    []string `json:"groups"`
	Expires   *string  `json:"expires"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

type CreateOnboardingKeyResponse struct {
	PrivateKey string        `json:"private_key"`
	Created    OnboardingKey `json:"created"`
}

type User struct {
	Id         string   `json:"id"`
	Username   string   `json:"username"`
	Avatar     string   `json:"avatar"`
	Enabled    bool     `json:"enabled"`
	Groups     []string `json:"groups"`
	Admin      bool     `json:"admin"`
	SuperAdmin bool     `json:"super_admin"`
	CreatedAt  string   `json:"created_at"`
	UpdatedAt  string   `json:"updated_at"`
}

type Environment struct {
	Name     string   `json:"name"`
	Secrets  []string `json:"secrets"`
	Policies []string `json:"policies"`
	Provider *string  `json:"provider"`
	Read     bool     `json:"read"`
	Write    bool     `json:"write"`
}

type Version struct {
	Version string `json:"version"`
}
