import { Types } from "cicada_client";

/**
 * Whether a git sourced filesystem's latest sync failed: Core sets
 * `last_error` when a sync fails and clears it on the next success.
 * The filesystem's page, every node page below it and the links to
 * them all show it as a Warning.
 */
export function syncFailing(
  filesystem: Pick<Types.FilesystemRecord, "last_error"> | undefined,
): boolean {
  return !!filesystem?.last_error;
}
