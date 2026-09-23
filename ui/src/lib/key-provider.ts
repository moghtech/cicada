import { Types } from "cicada_client";

/** The key provider page's config draft: the record plus the
 * write-only inline credential inputs. */
export type ProviderConfig = Types.KeyProviderRecord & {
  /** A new inline credential to store (never returned by the API). */
  credential: string;
  /** OVH KMS only: a new mTLS access certificate PEM to store. */
  certificate: string;
  /** OVH KMS only: the private key PEM for `certificate`. */
  certificate_key: string;
};

/** What saving a key provider's config draft sends. */
export type KeyProviderSave =
  /** Inline credential material and new file paths together. */
  | { conflict: true }
  | {
      conflict: false;
      /** The UpdateKeyProvider request, when there is anything to
       * update. */
      update?: Types.UpdateKeyProvider;
      /** The bootstrap key to move the stored credential onto, when
       * only the key changed. */
      moveKey?: Types.UpdateKeyProviderEncryptionKey;
    };

/** Translate the config draft into the update requests: new inline
 * credential material (with its bootstrap key) or file paths, never
 * both. A file path blanked while the provider holds one is sent as
 * `""`, the api's clear; untouched paths are left out. A bootstrap
 * key change without new material moves the stored credential to
 * that key, its own request. */
export function planKeyProviderSave(
  provider: Types.KeyProviderRecord,
  draft: Partial<ProviderConfig>,
): KeyProviderSave {
  const {
    credential,
    certificate,
    certificate_key,
    encryption_key,
    token_path,
    certificate_path,
    certificate_key_path,
    ...rest
  } = draft;
  const inline = !!(credential || certificate || certificate_key);
  const files = !!(token_path || certificate_path || certificate_key_path);
  if (inline && files) return { conflict: true };
  const pathValue = (
    value: string | null | undefined,
    stored: string | null | undefined,
  ) => (value ? value : value === "" && stored ? "" : undefined);
  const paths = {
    token_path: pathValue(token_path, provider.token_path),
    certificate_path: pathValue(certificate_path, provider.certificate_path),
    certificate_key_path: pathValue(
      certificate_key_path,
      provider.certificate_key_path,
    ),
  };
  const pathUpdate =
    !inline && Object.values(paths).some((value) => value !== undefined);
  const moveKey =
    !inline &&
    !pathUpdate &&
    provider.credential_set &&
    encryption_key !== undefined
      ? { id: provider.id, encryption_key }
      : undefined;
  const update =
    Object.keys(rest).length || inline || pathUpdate
      ? ({
          id: provider.id,
          ...rest,
          ...(inline
            ? {
                credential: credential || undefined,
                certificate: certificate || undefined,
                certificate_key: certificate_key || undefined,
                encryption_key,
              }
            : {}),
          ...(pathUpdate ? paths : {}),
        } as Types.UpdateKeyProvider)
      : undefined;
  return { conflict: false, update, moveKey };
}
