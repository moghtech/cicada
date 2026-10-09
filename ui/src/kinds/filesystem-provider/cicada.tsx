import { type FilesystemProviderKindModule } from ".";
import { apiKeyIdError, cicadaEndpointError } from "@/lib/cicada";
import { CICADA_AUTH } from "@/kinds/shared/connections";

/** Everything Cicada (another Cicada Core) specific in the frontend:
 * the remote Core's http(s) address, and a credential authenticating
 * as a remote user in one of two auth modes (see [CICADA_AUTH]).
 * Filesystems name the remote filesystem (and a folder / file in
 * it) themselves. */
export const Cicada: FilesystemProviderKindModule = {
  description:
    "Another Cicada Core filesystems source their files from, authenticated as a remote user with an API key or a signing key. Each filesystem names its remote filesystem on its own page.",
  labels: {
    endpoint: "Cicada Core Address",
    endpointPlaceholder: "https://cicada.example.com",
    endpointDescription:
      "The remote Core's address. https is strongly recommended: over http the file contents travel unencrypted. Filesystems name their remote filesystem on their own page.",
    ...CICADA_AUTH.labels.ApiKey,
  },
  auth: CICADA_AUTH,
  // A remote Core always needs a credential.
  credentialSources: ["Database", "File"],
  credentialNoun: "credential",
  // An http(s) url (http warned of), never a local path, even for a
  // super admin.
  endpointError: (endpoint) => cicadaEndpointError(endpoint),
  localEndpoints: false,
  validate: {
    credential_id: (credential_id, values) =>
      values.auth_mode === "SigningKey" ? null : apiKeyIdError(credential_id),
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
