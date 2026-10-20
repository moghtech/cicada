/**
 * Core's rules for what of a Vault / OpenBao provider reaches a Vault
 * url: a KV location (a secret mapping's `path`, an External key's
 * location) and the provider's own settings (`namespace`, `kv_mount`,
 * `auth_mount`, decision D18). Checked here as Core checks them,
 * with its words, so a draft Core would refuse (400) survives to be
 * fixed.
 */

/** What no segment of a Vault path may be or hold (Core's
 * `PATH_RULE`). */
export const VAULT_PATH_RULE =
  "empty, '.' or '..' path components, '%', '?', '#', '\\' or control characters";

/**
 * Core's `valid_path_mode_name`: a path whose every '/'-separated
 * segment is plain. It reaches a Vault url, whose parser resolves dot
 * segments (`kv/../../sys/...` would aim the provider's token at any
 * Vault api path), so no segment may be empty, `.` or `..`, and
 * nothing the parser would re-interpret may appear: `%` (`%2e%2e` is a
 * dot segment too), `?`, `#`, `\` or a control character.
 */
export function validVaultPath(name: string): boolean {
  return (
    !!name &&
    !/[%?#\\\u0000-\u001f\u007f-\u009f]/.test(name) &&
    name.split("/").every((part) => part && part !== "." && part !== "..")
  );
}

/** A Vault provider's own settings, by request field: where it works
 * (`namespace`, sent as `X-Vault-Namespace`), where the KV v2 engine
 * is mounted (`kv_mount`, for a nested mount: every KV path on the
 * provider is then the location under it) and where the auth method
 * of its login is mounted (`auth_mount`, `auth/` included: the
 * AppRole login with a role id, or the JWT login of a workload
 * identity). */
export const VAULT_SETTING_FIELDS = [
  "namespace",
  "kv_mount",
  "auth_mount",
] as const;

export type VaultSettingField = (typeof VAULT_SETTING_FIELDS)[number];

/**
 * Core's refusal of a Vault setting (`validate_vault_setting`), word
 * for word; `null` when Core takes it. Empty is no setting (unset on
 * a create, a clear on an update). Anything else is a path written
 * without surrounding slashes or whitespace (refused, never trimmed,
 * so a value reads back as configured) whose segments are plain (see
 * [validVaultPath]); the namespace, sent as a header, in ASCII; the
 * auth mount (of the AppRole or JWT login), an auth method's, under
 * `auth/`.
 */
export function vaultSettingError(
  field: VaultSettingField,
  value: string,
): string | null {
  if (!value) return null;
  const refused = (why: string) => `Invalid Vault '${field}': ${why}`;
  if (value.trim() !== value || value.startsWith("/") || value.endsWith("/")) {
    return refused("write it without surrounding slashes or whitespace");
  }
  if (!validVaultPath(value)) {
    return refused(`it must not contain ${VAULT_PATH_RULE}`);
  }
  if (field === "namespace" && /[^\u0000-\u007f]/.test(value)) {
    return refused("it is sent as a header, in printable ASCII");
  }
  if (field === "auth_mount" && !value.startsWith("auth/")) {
    return refused(
      "an auth method is mounted under 'auth/', eg. 'auth/approle'",
    );
  }
  return null;
}

/** The first of a draft's Vault settings Core refuses, as
 * [vaultSettingError] words it; `undefined` when it takes them all
 * (a setting left out is unchanged). */
export function vaultSettingsError(
  draft: Partial<Record<VaultSettingField, string | null>>,
): string | undefined {
  for (const field of VAULT_SETTING_FIELDS) {
    const error = vaultSettingError(field, draft[field] ?? "");
    if (error) return error;
  }
  return undefined;
}

/** A create request's Vault settings: each set one of a Vault
 * provider (`vault`), and none of any other kind's, which Core
 * refuses (400, an empty one included). Every field is present, so a
 * leftover of a Vault draft is visibly left out. */
export function vaultSettings(
  vault: boolean,
  values: Record<VaultSettingField, string>,
): Record<VaultSettingField, string | undefined> {
  return {
    namespace: (vault && values.namespace) || undefined,
    kv_mount: (vault && values.kv_mount) || undefined,
    auth_mount: (vault && values.auth_mount) || undefined,
  };
}

/** A provider page's draft errors of its Vault settings, by field: a
 * setting left out of the draft (unchanged) has none. */
export function vaultSettingErrors(
  draft: Partial<Record<VaultSettingField, string | null>>,
): Record<VaultSettingField, string | null> {
  const error = (field: VaultSettingField) => {
    const value = draft[field];
    return value === undefined || value === null
      ? null
      : vaultSettingError(field, value);
  };
  return {
    namespace: error("namespace"),
    kv_mount: error("kv_mount"),
    auth_mount: error("auth_mount"),
  };
}
