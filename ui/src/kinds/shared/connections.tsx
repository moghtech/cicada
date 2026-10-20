import { TextInput } from "@mantine/core";
import { type UseFormReturnType } from "@mantine/form";
import { cicadaCredentialError } from "@/lib/cicada";
import { endpointUserinfoError } from "@/lib/endpoint-reentry";
import {
  VAULT_PATH_RULE,
  VAULT_SETTING_FIELDS,
  validVaultPath,
  vaultSettingError,
  type VaultSettingField,
} from "@/lib/vault";
import {
  type AnyCredentialSource,
  type KindAuthModes,
  type KindIdentity,
  type ProviderKindLabels,
} from "@/lib/kind-modules";
import { type ReactNode } from "react";

/**
 * The connections secret providers and key providers share: the
 * same Vault / OpenBao, Barbican or Cicada Core is reached the same
 * way whichever of the two uses it. Each kind module adds what is
 * its own (the description, the key provider's credential inputs,
 * the secret provider's mapping modes).
 */

/** The create form values a connection fills, in both forms. */
type ConnectionValues = {
  endpoint: string;
  auth_endpoint: string;
  credential_id: string;
};

/** A connection's create form inputs. The credential source decides
 * which apply: a workload identity (`Identity`) takes no credential
 * id (Core refuses one next to it). */
type ConnectionFields = <V extends ConnectionValues>(props: {
  form: UseFormReturnType<V>;
  credentialSource?: AnyCredentialSource;
}) => ReactNode;

/** The create form values a Vault connection fills, in both forms:
 * the connection and the provider's Vault settings. */
type VaultConnectionValues = ConnectionValues &
  Record<VaultSettingField, string>;

export const VAULT_LABELS: ProviderKindLabels = {
  endpoint: "Vault Address",
  endpointPlaceholder: "https://vault.example.com:8200",
  endpointDescription: "The Vault / OpenBao server address.",
  credentialId: {
    label: "AppRole Role ID",
    placeholder: "Log in via AppRole instead of a static token",
    description:
      "Optional. When set, the credential is the AppRole secret id and the provider logs in through the auth mount (auth/approle unless set below). Empty: a static token. Not with a workload identity.",
  },
  credential: "Token / Secret ID",
  credentialPlaceholder: "Vault token (or AppRole secret id)",
  tokenPath: "Token / Secret ID File Path",
  tokenPathPlaceholder:
    "Path to Vault token (or AppRole secret id) file on the Core host",
};

/** The inputs of a Vault provider's settings (decision D18), the
 * create forms' and the provider pages' alike: what each is, and
 * that empty leaves it to Vault's default. */
export const VAULT_SETTING_INPUTS: Record<
  VaultSettingField,
  { label: string; placeholder: string; description: string }
> = {
  namespace: {
    label: "Vault Namespace",
    placeholder: "admin, or admin/team-a",
    description:
      "The Vault namespace the provider works in (Vault Enterprise, HCP Vault Dedicated's admin), sent with every request, the login included. Empty: the root namespace.",
  },
  kv_mount: {
    label: "KV Mount",
    placeholder: "teams/a",
    description:
      "Where the KV v2 secrets engine is mounted, for a mount at a nested path: every KV path on the provider is then the location under it. Empty: the first segment of a KV path names the mount.",
  },
  auth_mount: {
    label: "Auth Mount",
    placeholder: "auth/approle, or auth/kubernetes",
    description:
      "Where the auth method is mounted (auth/ included): the provider logs in at {mount}/login, through AppRole with a role id, or with its workload identity token (the JWT login). Empty: auth/approle for AppRole, auth/kubernetes for a workload identity.",
  },
};

export const VAULT_CONNECTION_VALIDATORS = {
  endpoint: (endpoint: string) =>
    endpoint?.trim()
      ? endpointUserinfoError(endpoint)
      : "Vault address is required for Vault providers",
  namespace: (value: string) => vaultSettingError("namespace", value ?? ""),
  kv_mount: (value: string) => vaultSettingError("kv_mount", value ?? ""),
  auth_mount: (value: string) => vaultSettingError("auth_mount", value ?? ""),
};

/** A Vault provider's workload identity: the JWT login at the auth
 * mount, as a role. */
export const VAULT_IDENTITY: KindIdentity = {
  description:
    "Core logs in with the token at the auth mount (auth/kubernetes unless set above) as the role below, and renews the login as the token rotates.",
  fields: [
    {
      field: "role",
      label: "Role",
      placeholder: "cicada",
      description:
        "The role of the JWT login: which Vault policies the token gets, and which token claims it must carry.",
      required: true,
    },
  ],
};

/** Core's refusal of a Vault KV location which could leave its
 * mount (its words for a secret mapping's `path`). */
export const VAULT_LOCATION_ERROR = `Invalid Vault 'path': it must not contain ${VAULT_PATH_RULE}`;

/**
 * Core's rule for a Vault KV location: a secret mapping's `path`, and
 * an External key's location on a Vault provider. It reaches the KV
 * url, whose parser resolves dot segments (`kv/../../sys/...` would aim
 * the provider's token at any Vault api path), so no '/'-separated
 * component may be empty, `.` or `..`, and nothing the parser would
 * re-interpret may appear: `%` (`%2e%2e` is a dot segment too), `?`,
 * `#`, `\` or a control character. Checked as Core does: trimmed, then
 * without its surrounding slashes. `null` when Core takes it; an empty
 * location is the caller's case (each words its own "required").
 */
export function vaultLocationError(location: string): string | null {
  const trimmed = location.trim().replace(/^\/+|\/+$/g, "");
  return validVaultPath(trimmed) ? null : VAULT_LOCATION_ERROR;
}

/** The Vault address, the AppRole role id (a static token without;
 * none with a workload identity), and the provider's Vault settings,
 * each optional. */
export const VaultConnectionFields = <V extends VaultConnectionValues>({
  form,
  credentialSource,
}: {
  form: UseFormReturnType<V>;
  credentialSource?: AnyCredentialSource;
}) => (
  <>
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label={VAULT_LABELS.endpoint}
      placeholder={VAULT_LABELS.endpointPlaceholder}
      key={form.key("endpoint")}
    />
    {credentialSource !== "Identity" && (
      <TextInput
        {...form.getInputProps("credential_id")}
        label="AppRole Role ID (Optional)"
        placeholder={VAULT_LABELS.credentialId?.placeholder}
        key={form.key("credential_id")}
      />
    )}
    {VAULT_SETTING_FIELDS.map((field) => (
      <TextInput
        {...form.getInputProps(field)}
        label={`${VAULT_SETTING_INPUTS[field].label} (Optional)`}
        placeholder={VAULT_SETTING_INPUTS[field].placeholder}
        description={VAULT_SETTING_INPUTS[field].description}
        key={form.key(field)}
      />
    ))}
  </>
);

export const BARBICAN_LABELS: ProviderKindLabels = {
  endpoint: "Key Manager Endpoint",
  endpointPlaceholder: "https://keymanager.example.com:9311",
  endpointDescription: "The OpenStack Key Manager (Barbican) endpoint.",
  credentialId: {
    label: "Application Credential ID",
    placeholder: "The Keystone application credential id (UUID)",
    description:
      "Required for Barbican providers holding a credential. Not with a workload identity.",
  },
  credential: "Application Credential Secret",
  credentialPlaceholder: "The Keystone application credential secret",
  tokenPath: "Credential Secret File Path",
  tokenPathPlaceholder:
    "Path to application credential secret file on the Core host",
};

export const BARBICAN_CONNECTION_VALIDATORS = {
  endpoint: (endpoint: string) =>
    endpoint?.trim()
      ? endpointUserinfoError(endpoint)
      : "Endpoint is required for Barbican providers",
  auth_endpoint: (auth_endpoint: string) =>
    auth_endpoint?.trim()
      ? endpointUserinfoError(auth_endpoint)
      : "Keystone auth endpoint is required for Barbican providers",
  // A workload identity takes no application credential.
  credential_id: (
    credential_id: string,
    values?: { credential_source?: AnyCredentialSource },
  ) =>
    credential_id?.trim() || values?.credential_source === "Identity"
      ? null
      : "Application credential ID is required for Barbican providers",
};

/** A Barbican provider's workload identity: Keystone's federated
 * login, under an identity provider and protocol, scoped to a
 * project. */
export const BARBICAN_IDENTITY: KindIdentity = {
  description:
    "Core presents the token to Keystone's federated login (OS-FEDERATION) under the identity provider and protocol below, and scopes the Keystone token it gets to the project.",
  fields: [
    {
      field: "federation_idp",
      label: "Federation Identity Provider",
      placeholder: "The Keystone identity provider id",
      description:
        "The identity provider registered on Keystone which the platform's tokens are presented under.",
      required: true,
    },
    {
      field: "federation_protocol",
      label: "Federation Protocol",
      placeholder: "openid",
      description: "The federation protocol id. Empty: openid.",
      required: false,
    },
    {
      field: "project_id",
      label: "Project ID",
      placeholder: "The project (UUID) the token is scoped to",
      description:
        "The Keystone project the Key Manager secrets live in: the login's token is scoped to it.",
      required: true,
    },
  ],
};

/** The auth endpoint input of a kind authenticating at a separate
 * endpoint, on the provider pages: a Barbican provider's Keystone
 * endpoint, an OvhKms provider's OAuth2 token endpoint (with a
 * service account client id). */
export interface AuthEndpointInput {
  label: string;
  placeholder: string;
  description: string;
}

export const KEYSTONE_AUTH_ENDPOINT: AuthEndpointInput = {
  label: "Keystone Auth Endpoint",
  placeholder: "https://keystone.example.com:5000",
  description:
    "The Keystone identity endpoint the application credential, or the workload identity token, authenticates against.",
};

/** The Key Manager endpoint, the Keystone endpoint the application
 * credential authenticates against, and the credential's id (none
 * with a workload identity). */
export const BarbicanConnectionFields: ConnectionFields = ({
  form,
  credentialSource,
}) => (
  <>
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label={BARBICAN_LABELS.endpoint}
      placeholder={BARBICAN_LABELS.endpointPlaceholder}
      key={form.key("endpoint")}
    />
    <TextInput
      {...form.getInputProps("auth_endpoint")}
      withAsterisk
      label={KEYSTONE_AUTH_ENDPOINT.label}
      placeholder={KEYSTONE_AUTH_ENDPOINT.placeholder}
      key={form.key("auth_endpoint")}
    />
    {credentialSource !== "Identity" && (
      <TextInput
        {...form.getInputProps("credential_id")}
        withAsterisk
        label={BARBICAN_LABELS.credentialId?.label}
        placeholder={BARBICAN_LABELS.credentialId?.placeholder}
        key={form.key("credential_id")}
      />
    )}
  </>
);

/** The remote Cicada Core's address. */
export const CicadaAddressField: ConnectionFields = ({ form }) => (
  <TextInput
    {...form.getInputProps("endpoint")}
    withAsterisk
    label="Cicada Core Address"
    placeholder="https://cicada.example.com"
    key={form.key("endpoint")}
  />
);

/** The auth modes of the Cicada kind of every provider type (secret,
 * key and filesystem providers): what the credential inputs are in
 * each, and the credential's check ([cicadaCredentialError]). */
export const CICADA_AUTH: KindAuthModes = {
  descriptions: {
    ApiKey:
      "Authenticate as the remote user with one of its API keys (its Profile on the remote Core). Core exchanges the key for short-lived API tokens.",
    SigningKey:
      "Authenticate as the remote user with one of its signing keys (its Profile on the remote Core): every request is signed, and nothing reusable leaves this Core. The remote Core must be configured with this endpoint's address (its host, or one of its extra_hosts), and both Cores' clocks must agree (run NTP).",
  },
  labels: {
    ApiKey: {
      credentialId: {
        label: "API Key",
        placeholder: "K_…_K",
        description:
          "The remote user's API key; its secret is the credential. Only the token exchange ever sees the secret.",
      },
      credential: "API Secret",
      credentialPlaceholder: "S_…_S",
      tokenPath: "API Secret File Path",
      tokenPathPlaceholder: "Path to the API secret file on the Core host",
    },
    SigningKey: {
      credential: "Signing Key (Private Key)",
      credentialPlaceholder: "MC4CAQAw… or -----BEGIN PRIVATE KEY-----",
      tokenPath: "Signing Key File Path",
      tokenPathPlaceholder: "/etc/cicada/remote.key",
    },
  },
  identityLabels: {
    credential: "Credential",
    credentialPlaceholder: "API secret, or a signing key's private key",
    tokenPath: "Credential File Path",
    tokenPathPlaceholder: "Path to the credential file on the Core host",
  },
  credentialError: cicadaCredentialError,
};

/** The workload identity of the Cicada kind of every provider type:
 * the token is exchanged at the remote Core, which names the
 * workload user. Nothing else to configure here. */
export const CICADA_IDENTITY: KindIdentity = {
  description:
    "Core exchanges the token at the remote Core's /auth/token for short-lived API tokens: a trusted issuer rule there names the workload user the provider acts as.",
  fields: [],
};
