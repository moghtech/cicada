import { TextInput } from "@mantine/core";
import { type UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { Cicada } from "./cicada";
import { Git } from "./git";

import {
  CREDENTIAL_SOURCE_DESCRIPTIONS,
  mergeKindValidators,
  type AuthMode,
  type CredentialSource,
  type KindAuthModes,
  type KindIdentity,
  type ProviderKindLabels,
} from "@/lib/kind-modules";

/** Where a filesystem provider's credential lives: none at all (a
 * git host's public repositories), encrypted on the database, a
 * file on the Core host, or none with a workload identity (Cicada). */
export type FsCredentialSource = "None" | CredentialSource;

export const FS_CREDENTIAL_SOURCE_DESCRIPTIONS: Record<
  FsCredentialSource,
  string
> = {
  None: "The repository is public: no credential is needed to clone it.",
  ...CREDENTIAL_SOURCE_DESCRIPTIONS,
};

/** The create form values: strings, except the selected kind, auth
 * mode and credential source. */
export type CreateFilesystemProviderValues = {
  name: string;
  kind: Types.FilesystemProviderKind;
  endpoint: string;
  /** Kinds with auth modes (Cicada): how the provider authenticates,
   * which decides whether `credential_id` is sent. */
  auth_mode: AuthMode;
  credential_id: string;
  poll_interval_secs: string | number;
  credential_source: FsCredentialSource;
  credential: string;
  encryption_key: string;
  token_path: string;
  /** The workload identity token file path (`Identity` source,
   * Cicada only). */
  jwt_path: string;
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

/** Everything the frontend needs to support a filesystem provider
 * kind beyond the shared name / kind / poll interval fields. New
 * kinds implement this in their own file and register in
 * [KIND_MODULES]. */
export interface FilesystemProviderKindModule {
  /** The provider page's details description. */
  description: string;
  /** Labels of the endpoint and credential inputs. */
  labels: ProviderKindLabels;
  /** The kind's auth modes (Cicada): an Auth select follows the
   * endpoint, and the credential labels follow the mode. */
  auth?: KindAuthModes;
  /** The kind's workload identity (Cicada): the `Identity` credential
   * source is offered. */
  identity?: KindIdentity;
  /** The credential sources on offer (Git: "None" for public
   * repositories; Cicada: "Identity" for a workload identity). */
  credentialSources: FsCredentialSource[];
  /** What to enter again when an endpoint change needs the
   * credential (for the kinds without auth modes). */
  credentialNoun: string;
  /** The validation error of an endpoint: the viewer may set it
   * (`superAdmin`: a local path) and the kind takes its form. Not
   * part of `validate`: the create form's own endpoint check runs
   * first, and would be overridden. */
  endpointError: (endpoint: string, superAdmin: boolean) => string | null;
  /** Whether a super admin may use a local path as the endpoint
   * (git clones straight off the Core host). */
  localEndpoints: boolean;
  /** Validators for the kind specific fields. Only run while the
   * kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateFilesystemProviderValues) => string | null
  >;
  /** The provider page's Test popover. */
  test: {
    button: string;
    description: string;
    placeholder: string;
    /** Whether the test needs a source to test against. */
    required: boolean;
  };
  /** The source inputs of the filesystems sourced from the kind. */
  source: SourceLabels;
}

export const KIND_MODULES: Record<
  Types.FilesystemProviderKind,
  FilesystemProviderKindModule
> = {
  [Types.FilesystemProviderKind.Git]: Git,
  [Types.FilesystemProviderKind.Cicada]: Cicada,
};

/** A provider kind's module; Git for an unknown kind (a record
 * from before kinds, or one still loading). */
export function kindModule(
  kind: Types.FilesystemProviderKind | undefined,
): FilesystemProviderKindModule {
  return (kind && KIND_MODULES[kind]) || Git;
}

/** Display label for a provider kind. */
export function kindLabel(kind: Types.FilesystemProviderKind): string {
  switch (kind) {
    case Types.FilesystemProviderKind.Git:
      return "Git";
    case Types.FilesystemProviderKind.Cicada:
      return "Cicada";
  }
}

/** The endpoint input's description, noting the local path option
 * a super admin has on kinds allowing one. */
export function endpointDescription(
  kind: Types.FilesystemProviderKind | undefined,
  superAdmin: boolean,
): string | undefined {
  const module = kindModule(kind);
  const description = module.labels.endpointDescription;
  return module.localEndpoints && !superAdmin
    ? `${description} Only a super admin can use a local path on the Core host instead.`
    : description;
}

/** The create form's connection input of a filesystem provider: the
 * endpoint, labelled and described by the selected kind (with the
 * local path option a super admin has on kinds allowing one). */
export function EndpointField({
  form,
  superAdmin,
}: {
  form: UseFormReturnType<CreateFilesystemProviderValues>;
  superAdmin: boolean;
}) {
  const kind = form.getValues().kind;
  const labels = kindModule(kind).labels;
  return (
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label={labels.endpoint}
      description={endpointDescription(kind, superAdmin)}
      placeholder={labels.endpointPlaceholder}
      key={form.key("endpoint")}
    />
  );
}

/** Merge the module validators, gated on their kind being selected. */
export function kindValidators() {
  return mergeKindValidators<CreateFilesystemProviderValues>(KIND_MODULES);
}
