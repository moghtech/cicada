import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { Cicada } from "./cicada";
import { Git } from "./git";
import { OvhKms } from "./ovh";
import { Vault } from "./vault";

export type { CredentialSource } from "@/lib/kind-modules";
import {
  CREDENTIAL_SOURCE_DESCRIPTIONS as SHARED_SOURCE_DESCRIPTIONS,
  mergeKindValidators,
  type AnyCredentialSource,
  type AuthMode,
  type KindAuthModes,
  type KindIdentity,
  type ProviderKindLabels,
} from "@/lib/kind-modules";
import { validateRemoteEnvironmentRef } from "@/lib/environment";
import { vaultLocationError } from "@/kinds/shared/connections";

/** All create form values are strings, except the selected kind,
 * auth mode and credential source, and the intervals (a NumberInput's
 * number or string). The provider is the connection: what is reached
 * through it lives on the keys, mappings and filesystems linked to
 * it. */
export type CreateProviderValues = {
  name: string;
  kind: Types.ProviderKind;
  endpoint: string;
  /** Barbican's Keystone endpoint, an OVH KMS service account's token
   * endpoint (sent for no other kind). */
  auth_endpoint: string;
  /** OVH KMS only. */
  kms_id: string;
  credential_id: string;
  /** Vault only (sent for no other kind): the provider's Vault
   * settings, empty when unset. */
  namespace: string;
  kv_mount: string;
  auth_mount: string;
  /** Kinds with auth modes (Cicada): how the provider authenticates,
   * which decides whether `credential_id` is sent. */
  auth_mode: AuthMode;
  credential_source: AnyCredentialSource;
  credential: string;
  /** OVH KMS only. */
  certificate: string;
  certificate_key: string;
  encryption_key: string;
  token_path: string;
  /** OVH KMS only. */
  certificate_path: string;
  certificate_key_path: string;
  /** The workload identity (`Identity` source, sent for no other):
   * the token file path, and the kind's companions (Vault's role,
   * Barbican's federation idp / protocol / project). */
  jwt_path: string;
  role: string;
  federation_idp: string;
  federation_protocol: string;
  project_id: string;
  /** Kinds serving secrets: how long fetched values are cached. */
  cache_ttl_secs: string | number;
  /** Kinds serving filesystems: seconds between automatic syncs. */
  poll_interval_secs: string | number;
};

/** Where a provider's credential lives: none at all (a git host's
 * public repositories), encrypted on the database under a bootstrap
 * key, files on the Core host, or none with a workload identity. */
export const CREDENTIAL_SOURCE_DESCRIPTIONS: Record<
  AnyCredentialSource,
  string
> = {
  None: "The repository is public: no credential is needed to clone it.",
  ...SHARED_SOURCE_DESCRIPTIONS,
};

/** The inputs of a filesystem's source on a provider of the kind:
 * what `repo` / `subpath` name there, and whether a git ref
 * applies. */
export interface SourceLabels {
  repo: { label: string; description: string; placeholder: string };
  subpath: { label: string; description: string; placeholder: string };
  /** Git: a branch / tag to sync from. */
  gitRef: boolean;
}

/** The provider page's repository test (kinds serving filesystems,
 * through TestRepository): what it verifies, and what to name. */
export interface RepositoryTest {
  button: string;
  description: string;
  placeholder: string;
  /** How a success reads: the refs listed (Git), or the connection
   * verified (Cicada). */
  lists: "refs" | "connection";
}

/** Everything the frontend needs to support a provider kind beyond
 * the shared name / kind fields. New provider kinds implement this
 * in their own file and register in [KIND_MODULES]. */
export interface ProviderKindModule {
  /** One line explanation of the kind, shown on the provider's page. */
  description: string;
  /** Labels for the create form's credential inputs and the provider
   * page's config inputs. */
  labels: ProviderKindLabels;
  /** The kind's auth modes (Cicada): an Auth select follows the kind
   * fields, and the credential labels follow the mode. */
  auth?: KindAuthModes;
  /** The kind's workload identity (Vault, Barbican, Cicada): the
   * `Identity` credential source is offered, with the kind's
   * companion inputs. */
  identity?: KindIdentity;
  /** The kind takes no credential at all (Git: public repositories):
   * the `None` credential source is offered, and the provider page
   * offers to clear the credential. */
  anonymous?: boolean;
  /** What to enter again when an endpoint change needs the
   * credential, for a kind whose credential label reads awkwardly
   * in a sentence. Default: the credential label. */
  credentialNoun?: string;
  /** Validators for the kind specific fields (connection and
   * credential inputs). Only run while the kind is selected. The
   * endpoint's rule is `endpointError` in `lib/provider.ts`, the
   * create form's own. */
  validate: Record<
    string,
    (value: string, values: CreateProviderValues) => string | null
  >;
  /** Connection inputs rendered below the kind selector (the
   * credential source decides which apply: a workload identity takes
   * no credential id; a super admin may point a git provider at a
   * local path). */
  Fields: (props: {
    form: UseFormReturnType<CreateProviderValues>;
    superAdmin: boolean;
    credentialSource?: AnyCredentialSource;
  }) => ReactNode;
  /** Credential inputs for the selected credential source, rendered
   * below the Credential Storage selector. Kinds with auth modes
   * label them by the selected mode. The workload identity's inputs
   * are the form's own (see [IdentityFields]). */
  CredentialFields: (props: {
    form: UseFormReturnType<CreateProviderValues>;
    credentialSource: "Database" | "File";
    authMode: AuthMode;
  }) => ReactNode;
  /** The provider page's repository test (kinds serving
   * filesystems). */
  repositoryTest?: RepositoryTest;
  /** The source inputs of the filesystems sourced from the kind
   * (kinds serving filesystems). */
  source?: SourceLabels;
  /** The mapping modes the kind supports (kinds serving secrets).
   * Default: all. */
  modes?: Types.SecretMappingMode[];
}

export const KIND_MODULES: Record<Types.ProviderKind, ProviderKindModule> = {
  [Types.ProviderKind.OvhKms]: OvhKms,
  [Types.ProviderKind.Barbican]: Barbican,
  [Types.ProviderKind.Vault]: Vault,
  [Types.ProviderKind.Cicada]: Cicada,
  [Types.ProviderKind.Git]: Git,
};

/** A provider kind's module; Git for an unknown kind (a record still
 * loading). */
export function kindModule(
  kind: Types.ProviderKind | undefined,
): ProviderKindModule {
  return (kind && KIND_MODULES[kind]) || Git;
}

/** One line explanation of the kind, shown on the provider's page. */
export function kindDescription(kind: Types.ProviderKind): string | undefined {
  return KIND_MODULES[kind]?.description;
}

/** Display label for a provider kind. */
export function kindLabel(kind: Types.ProviderKind): string {
  switch (kind) {
    case Types.ProviderKind.OvhKms:
      return "OVH KMS";
    case Types.ProviderKind.Barbican:
      return "Barbican";
    case Types.ProviderKind.Vault:
      return "Vault / OpenBao";
    case Types.ProviderKind.Cicada:
      return "Cicada";
    case Types.ProviderKind.Git:
      return "Git";
  }
}

/** Display label for a resource type a provider serves (what each
 * kind serves is `KIND_SERVES` in `lib/provider.ts`). */
export const SERVES_LABELS: Record<Types.ProviderResource, string> = {
  [Types.ProviderResource.EncryptionKeys]: "Encryption Keys",
  [Types.ProviderResource.Secrets]: "Secrets",
  [Types.ProviderResource.Filesystems]: "Filesystems",
};

/** The source inputs of the filesystems sourced from a provider of
 * the kind: Git's while the kind is unknown (a record still
 * loading), or for a kind serving no filesystems. */
export function sourceLabels(
  kind: Types.ProviderKind | undefined,
): SourceLabels {
  return kindModule(kind).source ?? Git.source!;
}

/** Merge the module validators, gated on their kind being selected. */
export function kindValidators() {
  return mergeKindValidators<CreateProviderValues>(KIND_MODULES);
}

// ============== SECRET MAPPINGS ==============

/** The mapping modes a provider kind supports: a Cicada mapping
 * resolves a whole remote environment, so Map only. Every mode while
 * the kind is unknown. */
export function allowedModes(
  kind: Types.ProviderKind | undefined,
): Types.SecretMappingMode[] {
  return (
    (kind && KIND_MODULES[kind]?.modes) ??
    Object.values(Types.SecretMappingMode)
  );
}

/** Why a Cicada mapping cannot use Path mode: the server's 400. */
const CICADA_MAP_ONLY =
  "Cicada mappings resolve a whole remote environment: use Map mode";

/** How a secret mapping maps variable names onto the provider's
 * remote store. */
export const MODE_DESCRIPTIONS: Record<Types.SecretMappingMode, string> = {
  [Types.SecretMappingMode.Map]:
    "One remote secret holds every name as a key -> value map. One fetch per TTL serves all names.",
  [Types.SecretMappingMode.Path]:
    "Each name is its own remote secret under the configured path.",
};

/** [MODE_DESCRIPTIONS], worded for the provider kind: a Cicada
 * mapping's map is a whole remote environment. */
export function modeDescription(
  kind: Types.ProviderKind | undefined,
  mode: Types.SecretMappingMode,
): string {
  return kind === Types.ProviderKind.Cicada &&
    mode === Types.SecretMappingMode.Map
    ? "One remote environment's resolved secrets serve every name. One fetch per TTL serves all names."
    : MODE_DESCRIPTIONS[mode];
}

/** Whether a mapping on a provider of the kind takes a `field` (the
 * key within each fetched KV secret): Vault only (the server refuses
 * one on any other kind), and while the kind is unknown. */
export function takesField(kind: Types.ProviderKind | undefined): boolean {
  return !kind || kind === Types.ProviderKind.Vault;
}

/** Labels for a secret mapping's `path` input. What the path means
 * depends on the provider kind (unknown until one is selected), the
 * mapping mode, and a Vault provider's `kvMount`: under one, the
 * path is the location under that mount, which a Path mode mapping
 * may leave empty (its names directly under the mount). */
export function mappingPathInput(
  kind: Types.ProviderKind | undefined,
  mode: Types.SecretMappingMode,
  kvMount?: string | null,
): {
  label: string;
  placeholder: string;
  description: string;
  required: boolean;
} {
  const map = mode === Types.SecretMappingMode.Map;
  switch (kind) {
    case Types.ProviderKind.Vault:
      if (kvMount) {
        return {
          label: "KV Path",
          placeholder: map ? "path/to/map-secret" : "path/to/folder",
          description: map
            ? `The KV v2 secret holding the name -> value map, under the KV mount ${kvMount}`
            : `Each name is read at this location under the KV mount ${kvMount}: path/{name}. Empty: the names directly under the mount`,
          required: map,
        };
      }
      return {
        label: "KV Path",
        placeholder: map ? "mount/path/to/map-secret" : "mount/path/to/folder",
        description: map
          ? "The KV v2 secret holding the name -> value map"
          : "Each name is read at this location: path/{name}",
        required: true,
      };
    case Types.ProviderKind.Cicada:
      return {
        label: "Remote Environment",
        placeholder: "env_… or app/prod",
        description:
          "The environment on the remote Core, by id (env_…, which survives renames) or path. The mapping serves its full resolved secrets: its ancestors', its own and its mappings' values.",
        required: true,
      };
    case Types.ProviderKind.Barbican:
      return map
        ? {
            label: "Map Secret Name",
            placeholder: "The secret holding the name -> value map",
            description: "The Barbican secret holding the name -> value map",
            required: true,
          }
        : {
            label: "Name Prefix (Optional)",
            placeholder: "Prefix prepended to each name, eg. cicada/",
            description:
              "Each name is read from the secret named {prefix}{name}",
            required: false,
          };
    default:
      return {
        label: "Path",
        placeholder: map
          ? "The remote location of the map secret"
          : "The remote location names are read under",
        description: "Select a provider for kind specific guidance",
        required: map,
      };
  }
}

/** Validate a secret mapping's `path` against the provider kind and
 * mode, matching the server's requirements. Under a Vault provider's
 * `kvMount` the path is the location under that mount (see
 * [mappingPathInput]); without one, its first segment names the
 * mount. */
export function validateMappingPath(
  path: string,
  kind: Types.ProviderKind | undefined,
  mode: Types.SecretMappingMode,
  kvMount?: string | null,
): string | null {
  const map = mode === Types.SecretMappingMode.Map;
  switch (kind) {
    case Types.ProviderKind.Vault: {
      const trimmed = path?.trim().replace(/^\/+|\/+$/g, "") ?? "";
      if (!trimmed) {
        // Under a KV mount a Path mode mapping may read the names
        // directly under it; a map is a secret at a location.
        return kvMount && !map
          ? null
          : "KV path is required for Vault providers";
      }
      // Core's rule (it refuses the rest with this message): the path
      // reaches the KV url and must stay under its mount.
      const location = vaultLocationError(trimmed);
      if (location) return location;
      if (map && !kvMount && !trimmed.includes("/")) {
        return "Map mode needs the full location of the map secret (mount/sub/path)";
      }
      return null;
    }
    case Types.ProviderKind.Barbican:
      return map && !path?.trim()
        ? "Map mode needs the name of the secret holding the map"
        : null;
    case Types.ProviderKind.Cicada:
      return map ? validateRemoteEnvironmentRef(path ?? "") : CICADA_MAP_ONLY;
    default:
      // Without a provider the kind is unknown; the (required)
      // provider selection gates submission instead.
      return null;
  }
}
