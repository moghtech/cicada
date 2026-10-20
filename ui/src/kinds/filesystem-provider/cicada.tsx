import { type FilesystemProviderKindModule } from ".";
import { apiKeyIdError, cicadaEndpointError } from "@/lib/cicada";
import { identityValidators } from "@/lib/kind-modules";
import { CICADA_AUTH, CICADA_IDENTITY } from "@/kinds/shared/connections";

/** Everything Cicada (another Cicada Core) specific in the frontend:
 * the remote Core's http(s) address, and a credential authenticating
 * as a remote user in one of two auth modes (see [CICADA_AUTH]) or a
 * workload identity ([CICADA_IDENTITY]). Filesystems name the remote
 * filesystem (and a folder / file in it) themselves. */
export const Cicada: FilesystemProviderKindModule = {
  description:
    "Another Cicada Core filesystems source their files from, authenticated as a remote user with an API key, a signing key or a workload identity. Each filesystem names its remote filesystem on its own page.",
  labels: {
    endpoint: "Cicada Core Address",
    endpointPlaceholder: "https://cicada.example.com",
    endpointDescription:
      "The remote Core's address. https is strongly recommended: over http the file contents travel unencrypted. Filesystems name their remote filesystem on their own page.",
    ...CICADA_AUTH.labels.ApiKey,
  },
  auth: CICADA_AUTH,
  identity: CICADA_IDENTITY,
  // A remote Core always needs a credential, or a workload identity.
  credentialSources: ["Database", "File", "Identity"],
  credentialNoun: "credential",
  // An http(s) url (http warned of), never a local path, even for a
  // super admin.
  endpointError: (endpoint) => cicadaEndpointError(endpoint),
  localEndpoints: false,
  validate: {
    // The api key: in api key mode, with a credential to go with it.
    credential_id: (credential_id, values) =>
      values.auth_mode === "SigningKey" ||
      values.credential_source === "Identity"
        ? null
        : apiKeyIdError(credential_id),
    ...identityValidators(CICADA_IDENTITY),
  },
  test: {
    button: "Test Connection",
    description:
      "Verifies the endpoint and the credential against the remote Core, and that a remote filesystem is readable when one is named.",
    placeholder: "fs_… or remote filesystem name (optional)",
    required: false,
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
