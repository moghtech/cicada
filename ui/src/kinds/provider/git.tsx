import { PasswordInput, TextInput } from "@mantine/core";
import { type CreateProviderValues, type ProviderKindModule } from ".";
import {
  credentialValidators,
  type ProviderKindLabels,
} from "@/lib/kind-modules";

const GIT_LABELS: ProviderKindLabels = {
  endpoint: "Endpoint",
  endpointPlaceholder: "https://github.com",
  endpointDescription: "The base URL of the git host.",
  credential: "Https Token",
  credentialPlaceholder: "github_pat_...",
  tokenPath: "Token File Path",
  tokenPathPlaceholder: "/path/to/token",
};

/** The endpoint input's description, noting the local path option an
 * admin has. */
export function gitEndpointDescription(admin: boolean): string {
  return admin
    ? GIT_LABELS.endpointDescription!
    : `${GIT_LABELS.endpointDescription} A local path takes an admin.`;
}

/** Everything git host specific in the frontend: an https base URL
 * (or an admin's local path) and an optional https token.
 * Filesystems name the repository (and ref / subpath) themselves. */
export const Git: ProviderKindModule = {
  description: "A git host filesystems clone their repositories from.",
  labels: GIT_LABELS,
  // A git host's public repositories need no credential at all.
  anonymous: true,
  credentialNoun: "https token",
  validate: {
    ...credentialValidators<CreateProviderValues>(() => undefined),
  },
  Fields: ({ form, admin }) => (
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label={GIT_LABELS.endpoint}
      description={gitEndpointDescription(admin)}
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
    description: "Lists a repository's refs, verifying the connection.",
    placeholder: "org/configs",
    lists: "refs",
  },
  source: {
    repo: {
      label: "Repository",
      description: "The repository path under the endpoint.",
      placeholder: "org/configs",
    },
    subpath: {
      label: "Subpath",
      description: "The folder or file to sync. Empty: the repo root.",
      placeholder: "apps/config",
    },
    gitRef: true,
  },
};
