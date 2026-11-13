import { Types } from "cicada_client";
import type { ColorIntention } from "mogh_ui";
import { entityPath } from "@/lib/entity-paths";
import { ICONS } from "@/lib/icons";
import { settingsPath } from "@/lib/settings";

export const OPERATION_COLORS: Record<Types.LogOperation, ColorIntention> = {
  Read: "Neutral",
  Create: "Good",
  Update: "Unknown",
  Archive: "Warning",
  Delete: "Critical",
  Login: "Good",
};

export const ACTOR_ICONS: Record<Types.ClientType, typeof ICONS.User> = {
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
  RecoveryKey: ICONS.RecoveryKey,
  System: ICONS.Core,
};

/** What kind of client an actor is, for display. System is Core's
 * own work outside any request (the startup sync of the workload
 * users), never a client. */
export const ACTOR_LABELS: Record<Types.ClientType, string> = {
  User: "User",
  Device: "Device",
  OnboardingKey: "Onboarding key",
  RecoveryKey: "Recovery key",
  System: "Core",
};

/** The System actor's tooltip, in place of a client id. */
export const SYSTEM_ACTOR_LABEL =
  "Core's own work outside any request (the startup sync of the workload users)";

export const TARGET_ICONS: Record<Types.LogTargetKind, typeof ICONS.User> = {
  Filesystem: ICONS.Filesystem,
  Node: ICONS.File,
  Secret: ICONS.Secret,
  Environment: ICONS.Environment,
  Provider: ICONS.Provider,
  SecretMapping: ICONS.SecretMapping,
  LoginProvider: ICONS.LoginProvider,
  TrustedIssuer: ICONS.TrustedIssuer,
  EncryptionKey: ICONS.EncryptionKey,
  Checkpoint: ICONS.Checkpoint,
  Policy: ICONS.Policy,
  Role: ICONS.Role,
  User: ICONS.User,
  Device: ICONS.Device,
  OnboardingKey: ICONS.OnboardingKey,
  RecoveryKey: ICONS.RecoveryKey,
  ApiKey: ICONS.Access,
  ApiToken: ICONS.Access,
  SigningKey: ICONS.SigningKey,
};

/** A target's tooltip: its kind and, when the record has it, its
 * id. */
export function targetLabel(target: Types.LogTarget): string {
  return `${target.kind}${target.id ? ` (${target.id})` : ""}`;
}

/** An actor's tooltip: the kind of client and its id. */
export function actorLabel(actor: Types.LogActor): string {
  return actor.kind === Types.ClientType.System
    ? SYSTEM_ACTOR_LABEL
    : `${ACTOR_LABELS[actor.kind]} (${actor.id})`;
}

/** Where a target links: the resource's own page ([ENTITY_PATHS]).
 * Targets without an id (creates recorded by name, failed finds)
 * can't be routed, but for these fallbacks. The resource may be
 * deleted since; its page then 404s. */
export function targetLink(target: Types.LogTarget): string | undefined {
  const { kind, id, name, filesystem } = target;
  if (id) return entityPath(kind, id);
  switch (kind) {
    // A node falls back to its owning filesystem.
    case Types.LogTargetKind.Node:
      return filesystem
        ? entityPath(Types.LogTargetKind.Filesystem, filesystem)
        : undefined;
    // GetEnvironment resolves by id or name, so either routes.
    case Types.LogTargetKind.Environment:
      return name ? entityPath(kind, encodeURIComponent(name)) : undefined;
    // The login providers and trusted issuers from the Core config
    // are recorded by name: their pages are keyed by an auth id the
    // record does not have, so they link to the Login tab listing
    // them.
    case Types.LogTargetKind.LoginProvider:
    case Types.LogTargetKind.TrustedIssuer:
      return settingsPath("login");
    // A role recorded by name (a create, or a built-in role addressed
    // by its name) links to the Roles page: GetRole resolves a
    // built-in role's name, never a custom one's.
    case Types.LogTargetKind.Role:
      return "/roles";
    default:
      return undefined;
  }
}

/** The entity kind of each kind of actor with a page. A recovery key
 * has none (its actor is named after the device it recovered, the
 * id is the key's), nor does Core's own work (System). */
const ACTOR_KINDS: Record<Types.ClientType, Types.LogTargetKind | undefined> = {
  User: Types.LogTargetKind.User,
  Device: Types.LogTargetKind.Device,
  OnboardingKey: Types.LogTargetKind.OnboardingKey,
  RecoveryKey: undefined,
  System: undefined,
};

/** Where an actor links: the user / device / onboarding key page. */
export function actorLink(actor: Types.LogActor): string | undefined {
  const kind = ACTOR_KINDS[actor.kind];
  return kind && entityPath(kind, actor.id);
}
