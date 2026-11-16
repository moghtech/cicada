/** The fields naming a location on the Core host (provider
 * credential files and workload identity token files, a Disk key's
 * absolute file path, a Git provider endpoint that is a local path)
 * are admin only: no capability grants them, and the server refuses
 * them from anyone else (403). Core reads the file and sends it on
 * to the endpoint the provider names, so a user holding the
 * provider or key capabilities could otherwise pass on any file
 * Core can read (its JWT secret, database password, Disk key
 * files). Clearing one needs no admin, but the inputs are simply
 * disabled for anyone else. */

/** Why a host path input is disabled, for anyone but an admin. */
export const HOST_PATH_ADMIN = "Only an admin can set a path on the Core host.";

/** Why an absolute Disk key file path is refused, for anyone but an
 * admin. A relative path names a file inside Core's key directory,
 * which `encryption_key:create` / `:update` may set. */
export const DISK_PATH_ADMIN = "Only an admin can set an absolute path.";

/** What a Disk key's file path is, on the create form. The rules
 * (an absolute path is an admin's, a relative one stays in the key
 * directory) show as the field's error ([diskPathError]). */
export const DISK_PATH_DESCRIPTION =
  "The key file. Empty: <name>.ec in the key directory.";

/** The validation error of a Disk key file path, as Core refuses it
 * (`disk_key_path` in bin/core): an absolute one from anyone but an
 * admin (403), a relative one leaving the key directory (400: Core
 * splits the path on `/` alone, it runs on Linux). */
export function diskPathError(path: string, admin: boolean): string | null {
  const trimmed = path.trim();
  if (trimmed.startsWith("/")) return admin ? null : DISK_PATH_ADMIN;
  return trimmed.includes("\0") || trimmed.split("/").includes("..")
    ? "A relative path names a key file inside the key directory, so it cannot hold '..' or NUL characters."
    : null;
}

/** The validation error of a Disk key's name while its path is
 * empty: Core names the key file after the key, `<name>.ec` in the
 * key directory, which takes a name of one path component (400,
 * `disk_key_path_for`). Core trims the name first. */
export function diskKeyNameError(name: string, path: string): string | null {
  if (path.trim()) return null;
  const trimmed = name.trim();
  return trimmed === "." || trimmed === ".." || /[/\0]/.test(trimmed)
    ? "A Disk key without a path names its key file after the key, <name>.ec in the key directory, so the name must be a single path component: not '.' or '..', and without '/' or NUL characters. Enter a path."
    : null;
}

/** A host path input's description: `description`, plus why the
 * input is disabled (`note`) when the viewer is not an admin. */
export function hostPathDescription(
  description: string,
  admin: boolean,
  note: string = HOST_PATH_ADMIN,
): string {
  return admin ? description : `${description} ${note}`;
}

/** Whether a Git provider endpoint names a location on the Core
 * host (a local path or `file://` url, which git clones
 * straight off the host) rather than a remote git host. Cleartext
 * `http://` is refused by the server regardless, so only an https
 * url counts as remote. (A Cicada provider never takes a local
 * path, and does take http: see [cicadaEndpointError].) */
export function isLocalEndpoint(endpoint: string): boolean {
  const trimmed = endpoint.trim().toLowerCase();
  return (
    trimmed.length > 0 &&
    !trimmed.startsWith("https://") &&
    !trimmed.startsWith("http://")
  );
}

/** The validation error of a Git provider endpoint the viewer may
 * not set: a local one, for anyone but an admin. */
export function localEndpointError(
  endpoint: string,
  admin: boolean,
): string | null {
  return !admin && isLocalEndpoint(endpoint)
    ? "Only an admin can use a local path endpoint (anything but an https url)."
    : null;
}

/** A create form's credential source option naming a file on the
 * Core host (`File`: credential files, `Identity`: a workload
 * identity token file): disabled (and labelled so) for anyone but an
 * admin. */
export function hostSourceOption(
  value: "File" | "Identity",
  label: string,
  admin: boolean,
) {
  return {
    value,
    label: admin ? label : `${label} (admin only)`,
    disabled: !admin,
  };
}

/** A create form's credential source option for files on the Core
 * host: disabled (and labelled so) for anyone but an admin. */
export function hostFileOption(label: string, admin: boolean) {
  return hostSourceOption("File", label, admin);
}
