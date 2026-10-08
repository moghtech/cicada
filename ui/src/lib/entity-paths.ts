import { Types } from "cicada_client";

/**
 * The route of each entity kind's page (the router's `…/:id`
 * routes), `undefined` for a kind without one: api keys, their
 * tokens and signing keys only appear on their owner's profile, and
 * recovery keys have no page of their own. The one table the links
 * (resource links, log targets and actors, the dashboard) build
 * their paths from.
 */
export const ENTITY_PATHS = {
  Filesystem: "/filesystems",
  Node: "/nodes",
  Secret: "/secrets",
  Environment: "/environments",
  SecretProvider: "/secret-providers",
  SecretMapping: "/secret-mappings",
  FilesystemProvider: "/filesystem-providers",
  KeyProvider: "/key-providers",
  EncryptionKey: "/encryption-keys",
  Checkpoint: "/checkpoints",
  Policy: "/policies",
  User: "/users",
  Device: "/devices",
  OnboardingKey: "/onboarding-keys",
  LoginProvider: "/login-providers",
  TrustedIssuer: "/trusted-issuers",
  ApiKey: undefined,
  ApiToken: undefined,
  SigningKey: undefined,
  RecoveryKey: undefined,
} as const satisfies Record<Types.LogTargetKind, string | undefined>;

/** The page of the entity `kind` with `id` (or, where the page
 * resolves one, its name), `undefined` when the kind has none. */
export function entityPath(
  kind: Types.LogTargetKind,
  id: string,
): string | undefined {
  const path: string | undefined = ENTITY_PATHS[kind];
  return path && `${path}/${id}`;
}
