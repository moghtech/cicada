import { type FilesystemProviderKindModule } from ".";
import { endpointUserinfoError } from "@/lib/endpoint-reentry";
import { localEndpointError } from "@/lib/host-paths";

/** Everything git host specific in the frontend: an https base URL
 * (or a super admin's local path) and an optional https token.
 * Filesystems name the repository (and ref / subpath) themselves. */
export const Git: FilesystemProviderKindModule = {
  description:
    "The git host filesystems source their repositories from: the base URL and the access token. Each filesystem names its repository on its own page.",
  labels: {
    endpoint: "Endpoint",
    endpointPlaceholder: "https://github.com",
    endpointDescription:
      "The base https URL of the git host. Filesystems name their repository (appended to this URL) on their own page.",
    credential: "Https Token",
    credentialPlaceholder: "github_pat_...",
    tokenPath: "Token File Path",
    tokenPathPlaceholder: "/path/to/token",
  },
  credentialSources: ["None", "Database", "File"],
  credentialNoun: "https token",
  endpointError: (endpoint, superAdmin) =>
    endpointUserinfoError(endpoint) ?? localEndpointError(endpoint, superAdmin),
  localEndpoints: true,
  validate: {},
  test: {
    button: "Test Repository",
    description:
      "Lists the remote's refs for a repository on this provider, verifying the endpoint, credential and repository.",
    placeholder: "org/configs",
    required: true,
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
