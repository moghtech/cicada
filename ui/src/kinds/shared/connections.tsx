import { TextInput } from "@mantine/core";
import { type UseFormReturnType } from "@mantine/form";
import { endpointUserinfoError } from "@/lib/endpoint-reentry";
import { type ProviderKindLabels } from "@/lib/kind-modules";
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

export const VAULT_LABELS: ProviderKindLabels = {
  endpoint: "Vault Address",
  endpointPlaceholder: "https://vault.example.com:8200",
  endpointDescription: "The Vault / OpenBao server address.",
  credentialId: {
    label: "AppRole Role ID",
    placeholder: "Log in via AppRole instead of a static token",
    description:
      "Optional. When set, the credential is the AppRole secret id and the provider logs in through auth/approle/login. Empty: a static token.",
  },
  credential: "Token / Secret ID",
  credentialPlaceholder: "Vault token (or AppRole secret id)",
  tokenPath: "Token / Secret ID File Path",
  tokenPathPlaceholder:
    "Path to Vault token (or AppRole secret id) file on the Core host",
};

export const VAULT_CONNECTION_VALIDATORS = {
  endpoint: (endpoint: string) =>
    endpoint?.trim()
      ? endpointUserinfoError(endpoint)
      : "Vault address is required for Vault providers",
};

/** The Vault address, and the AppRole role id (a static token
 * without). */
export const VaultConnectionFields: ConnectionFields = ({ form }) => (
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
