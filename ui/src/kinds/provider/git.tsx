import { PasswordInput, TextInput } from "@mantine/core";
import { type CreateProviderValues, type ProviderKindModule } from ".";
import {
  credentialValidators,
  type ProviderKindLabels,
} from "@/lib/kind-modules";

const GIT_LABELS: ProviderKindLabels = {
  endpoint: "Endpoint",
  endpointPlaceholder: "https://github.com",
  endpointDescription:
    "The base https URL of the git host. Filesystems name their repository (appended to this URL) on their own page.",
  credential: "Https Token",
  credentialPlaceholder: "github_pat_...",
  tokenPath: "Token File Path",
  tokenPathPlaceholder: "/path/to/token",
};

/** The endpoint input's description, noting the local path option a
 * super admin has. */
export function gitEndpointDescription(superAdmin: boolean): string {
  return superAdmin
    ? GIT_LABELS.endpointDescription!
    : `${GIT_LABELS.endpointDescription} Only a super admin can use a local path on the Core host instead.`;
}

/** Everything git host specific in the frontend: an https base URL
 * (or a super admin's local path) and an optional https token.
 * Filesystems name the repository (and ref / subpath) themselves. */
export const Git: ProviderKindModule = {
  description:
    "The git host filesystems source their repositories from: the base URL and the access token. Each filesystem names its repository on its own page.",
  labels: GIT_LABELS,
  // A git host's public repositories need no credential at all.
  anonymous: true,
  credentialNoun: "https token",
  validate: {
    ...credentialValidators<CreateProviderValues>(() => undefined),
  },
  Fields: ({ form, superAdmin }) => (
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label={GIT_LABELS.endpoint}
      description={gitEndpointDescription(superAdmin)}
      placeholder={GIT_LABELS.endpointPlaceholder}
      key={form.key("endpoint")}
    />
  ),
  CredentialFields: ({ form, credentialSource }) =>
    credentialSource === "Database" ? (
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk
        label={GIT_LABELS.credential}
        placeholder={GIT_LABELS.credentialPlaceholder}
        key={form.key("credential")}
      />
    ) : (
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label={GIT_LABELS.tokenPath}
        placeholder={GIT_LABELS.tokenPathPlaceholder}
        key={form.key("token_path")}
      />
    ),
  repositoryTest: {
    button: "Test Repository",
    description:
      "Lists the remote's refs for a repository on this provider, verifying the endpoint, credential and repository.",
    placeholder: "org/configs",
    lists: "refs",
  },
  source: {
    repo: {
      label: "Repository",
      description:
        "The repository path on the provider, appended to its endpoint.",
      placeholder: "org/configs",
    },
    subpath: {
      label: "Subpath",
      description:
        "The repo subfolder or file to materialize. A file becomes the only file at the filesystem root. Empty: the repo root.",
      placeholder: "apps/config",
    },
    gitRef: true,
  },
};
