import { PasswordInput, TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import { type CreateProviderValues, type ProviderKindModule } from ".";
import { apiKeyIdError } from "@/lib/cicada";
import { credentialValidators, identityValidators } from "@/lib/kind-modules";
import {
  CICADA_AUTH,
  CICADA_IDENTITY,
  CicadaAddressField,
} from "@/kinds/shared/connections";

/** Everything Cicada (another Cicada Core) specific in the frontend:
 * create form fields + validation, and the provider page config
 * labels. The provider authenticates as a remote user in one of two
 * auth modes (the create form's Auth select, see [CICADA_AUTH]) or
 * with a workload identity ([CICADA_IDENTITY]). The remote
 * encryption key wrapping each master key lives on the encryption
 * key, the remote environment each mapping serves on the mapping,
 * and the remote filesystem each filesystem syncs on the
 * filesystem. */
export const Cicada: ProviderKindModule = {
  description:
    "The connection to another Cicada Core, authenticated as a remote user with an API key, a signing key or a workload identity. Keys created on it are wrapped under a remote encryption key flagged KMS there (only the wrapped blob is stored), each mapping names a remote environment whose full resolved secrets serve the local one, and each filesystem names a remote filesystem to source its files from.",
  labels: {
    endpoint: "Cicada Core Address",
    endpointPlaceholder: "https://cicada.example.com",
    endpointDescription:
      "The remote Core's address. https is strongly recommended: over http the key material, secret values and file contents travel unencrypted.",
    ...CICADA_AUTH.labels.ApiKey,
  },
  auth: CICADA_AUTH,
  identity: CICADA_IDENTITY,
  modes: [Types.SecretMappingMode.Map],
  validate: {
    // The api key: in api key mode, with a credential to go with it.
    credential_id: (credential_id, values) =>
      values.auth_mode === "SigningKey" ||
      values.credential_source === "Identity"
        ? null
        : apiKeyIdError(credential_id),
    ...credentialValidators<CreateProviderValues>(() => CICADA_AUTH),
    ...identityValidators(CICADA_IDENTITY),
  },
  Fields: CicadaAddressField,
  CredentialFields: ({ form, credentialSource, authMode }) => {
    const labels = CICADA_AUTH.labels[authMode];
    return credentialSource === "Database" ? (
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk
        label={labels.credential}
        placeholder={labels.credentialPlaceholder}
        key={form.key("credential")}
      />
    ) : (
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label={labels.tokenPath}
        placeholder={labels.tokenPathPlaceholder}
        key={form.key("token_path")}
      />
    );
  },
  repositoryTest: {
    button: "Test Filesystem",
    description:
      "Verifies the endpoint and the credential against the remote Core, and that the named remote filesystem is readable.",
    placeholder: "fs_… or remote filesystem name",
    lists: "connection",
  },
  source: {
    repo: {
      label: "Remote Filesystem",
      description:
        "The filesystem on the remote Core, by id (fs_…, which survives renames) or name.",
      placeholder: "fs_… or configs",
    },
    subpath: {
      label: "Remote Path",
      description:
        "The remote folder or file to materialize. A file becomes the only file at the filesystem root. Empty: the remote filesystem's root.",
      placeholder: "apps/config",
    },
    gitRef: false,
  },
};
