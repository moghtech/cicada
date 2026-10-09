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
  type KindAuthModes,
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

/** A connection's create form inputs. */
type ConnectionFields = <V extends ConnectionValues>(props: {
  form: UseFormReturnType<V>;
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
      "Optional. When set, the credential is the AppRole secret id and the provider logs in through the AppRole mount (auth/approle unless set below). Empty: a static token.",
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
      "The Vault namespace the provider works in (Vault Enterprise, HCP Vault Dedicated's admin), sent with every request, the AppRole login included. Empty: the root namespace.",
  },
  kv_mount: {
    label: "KV Mount",
    placeholder: "teams/a",
    description:
      "Where the KV v2 secrets engine is mounted, for a mount at a nested path: every KV path on the provider is then the location under it. Empty: the first segment of a KV path names the mount.",
  },
  approle_mount: {
    label: "AppRole Mount",
    placeholder: "auth/approle",
    description:
      "Where the AppRole auth method is mounted (auth/ included), for AppRole logins: the provider logs in at {mount}/login. Empty: auth/approle.",
  },
};

export const VAULT_CONNECTION_VALIDATORS = {
  endpoint: (endpoint: string) =>
    endpoint?.trim()
      ? endpointUserinfoError(endpoint)
      : "Vault address is required for Vault providers",
  namespace: (value: string) => vaultSettingError("namespace", value ?? ""),
  kv_mount: (value: string) => vaultSettingError("kv_mount", value ?? ""),
  approle_mount: (value: string) =>
    vaultSettingError("approle_mount", value ?? ""),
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

/** The Vault address, the AppRole role id (a static token without),
 * and the provider's Vault settings, each optional. */
export const VaultConnectionFields = <V extends VaultConnectionValues>({
  form,
}: {
  form: UseFormReturnType<V>;
}) => (
  <>
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label={VAULT_LABELS.endpoint}
      placeholder={VAULT_LABELS.endpointPlaceholder}
      key={form.key("endpoint")}
    />
    <TextInput
      {...form.getInputProps("credential_id")}
      label="AppRole Role ID (Optional)"
      placeholder={VAULT_LABELS.credentialId?.placeholder}
      key={form.key("credential_id")}
    />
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
    description: "Required for Barbican providers.",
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
  credential_id: (credential_id: string) =>
    credential_id?.trim()
      ? null
      : "Application credential ID is required for Barbican providers",
};

/** The Key Manager endpoint, the Keystone endpoint the application
 * credential authenticates against, and the credential's id. */
export const BarbicanConnectionFields: ConnectionFields = ({ form }) => (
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
      label="Keystone Auth Endpoint"
      placeholder="https://keystone.example.com:5000"
      key={form.key("auth_endpoint")}
    />
    <TextInput
      {...form.getInputProps("credential_id")}
      withAsterisk
      label={BARBICAN_LABELS.credentialId?.label}
      placeholder={BARBICAN_LABELS.credentialId?.placeholder}
      key={form.key("credential_id")}
    />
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
  credentialError: cicadaCredentialError,
};
