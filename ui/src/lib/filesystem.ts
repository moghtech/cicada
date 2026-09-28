import { Types } from "cicada_client";
import { validateRemoteEnvironmentRef } from "@/lib/environment";

/**
 * Whether a sourced filesystem's latest sync failed: Core sets
 * `last_error` when a sync fails and clears it on the next success.
 * The filesystem's page, every node page below it and the links to
 * them all show it as a Warning.
 */
export function syncFailing(
  filesystem: Pick<Types.FilesystemRecord, "last_error"> | undefined,
): boolean {
  return !!filesystem?.last_error;
}

/** The most remote environments a Cicada source renders with. */
export const MAX_SOURCE_ENVIRONMENTS = 32;

/**
 * Core's rule for a Cicada source's `source_environments`: at most
 * {@link MAX_SOURCE_ENVIRONMENTS}, each a remote environment id or
 * path (see {@link validateRemoteEnvironmentRef}), none listed twice
 * (compared as Core stores them: trimmed of whitespace and `/`).
 * Returns the error message to show, or null when the list is valid.
 */
export function validateRemoteEnvironments(
  environments: string[],
): string | null {
  if (environments.length > MAX_SOURCE_ENVIRONMENTS) {
    return `At most ${MAX_SOURCE_ENVIRONMENTS} remote environments`;
  }
  const seen = new Set<string>();
  for (const environment of environments) {
    const error = validateRemoteEnvironmentRef(environment);
    if (error) return error;
    const normalized = environment.trim().replace(/^\/+|\/+$/g, "");
    if (seen.has(normalized)) return `'${normalized}' is listed twice`;
    seen.add(normalized);
  }
  return null;
}

/** What a Cicada source's files hold (its `source_environments`,
 * empty = raw): the stored templates, or the remote Core's
 * rendering of them against remote environments. */
export type ContentMode = "Raw" | "Rendered";

export const CONTENT_MODE_DESCRIPTIONS: Record<ContentMode, string> = {
  Raw: "Files sync as stored on the remote: placeholders resolve here, against the environments devices mount with.",
  Rendered:
    "The remote Core resolves placeholders against the remote environments. Files arrive with the secrets in them and never interpolate here.",
};

/** The warning of a rendered Cicada source: what its files expose. */
export const RENDERED_SECRETS_WARNING =
  "Rendered files hold the resolved remote secrets: any secret of the listed environments (their ancestors' and their mappings' values included) can end up in them, and anyone who can read this filesystem can read them.";
