/** The fields naming a location on the Core host (provider
 * credential files, a Disk key's file, a filesystem provider
 * endpoint that is a local path) are super admin only: the server
 * refuses them from any other admin (403). Core reads the file and
 * sends it on to the endpoint the provider names, so a plain admin
 * could otherwise pass on any file Core can read (its JWT secret,
 * database password, Disk key files). Clearing one needs no super
 * admin, but the inputs are simply disabled for other admins. */

/** Why a host path input is disabled, for anyone but a super admin. */
export const HOST_PATH_SUPER_ADMIN =
  "Only a super admin can set a path on the Core host: Core reads the file and sends it on, so the path could name any file Core can read.";

/** Why a Disk key's file path is disabled, for anyone but a super
 * admin. */
export const DISK_PATH_SUPER_ADMIN =
  "Only a super admin can set a Disk key's file: Core reads (or writes) the file at the path, so it could name any file on the Core host.";

/** A host path input's description: `description`, plus why the
 * input is disabled (`note`) when the viewer is not a super admin. */
export function hostPathDescription(
  description: string,
  superAdmin: boolean,
  note: string = HOST_PATH_SUPER_ADMIN,
): string {
  return superAdmin ? description : `${description} ${note}`;
}

/** Whether a git filesystem provider endpoint names a location on
 * the Core host (a local path or `file://` url, which git clones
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

/** The validation error of a filesystem provider endpoint the
 * viewer may not set: a local one, for anyone but a super admin. */
export function localEndpointError(
  endpoint: string,
  superAdmin: boolean,
): string | null {
  return !superAdmin && isLocalEndpoint(endpoint)
    ? "Only a super admin can use a local path endpoint (anything but an https url)."
    : null;
}

/** A create form's credential source option for files on the Core
 * host: disabled (and labelled so) for anyone but a super admin. */
export function hostFileOption(label: string, superAdmin: boolean) {
  return {
    value: "File",
    label: superAdmin ? label : `${label} (super admin only)`,
    disabled: !superAdmin,
  };
}
