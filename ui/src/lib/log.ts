import { Types } from "cicada_client";
import type { ColorIntention } from "mogh_ui";
import { ICONS } from "@/lib/icons";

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
  SecretProvider: ICONS.SecretProvider,
  SecretMapping: ICONS.SecretMapping,
  FilesystemProvider: ICONS.FilesystemProvider,
  KeyProvider: ICONS.KeyProvider,
  LoginProvider: ICONS.LoginProvider,
  TrustedIssuer: ICONS.TrustedIssuer,
  EncryptionKey: ICONS.EncryptionKey,
  Checkpoint: ICONS.Checkpoint,
  Policy: ICONS.Policy,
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

/** Where a target links: the resource's own page. Targets without
 * an id (creates recorded by name, failed finds) can't be routed —
 * node targets fall back to their owning filesystem, the rest
 * don't link. The resource may be deleted since; its page then
 * 404s. */
export function targetLink(target: Types.LogTarget): string | undefined {
  const { id, name, filesystem } = target;
  switch (target.kind) {
    case Types.LogTargetKind.Filesystem:
      return id ? `/filesystems/${id}` : undefined;
    case Types.LogTargetKind.Node:
      return id
        ? `/nodes/${id}`
        : filesystem
          ? `/filesystems/${filesystem}`
          : undefined;
    case Types.LogTargetKind.Secret:
      return id ? `/secrets/${id}` : undefined;
    case Types.LogTargetKind.Environment:
      // GetEnvironment resolves by id or name, so either routes.
      return id
        ? `/environments/${id}`
        : name
          ? `/environments/${encodeURIComponent(name)}`
          : undefined;
    case Types.LogTargetKind.SecretProvider:
      return id ? `/secret-providers/${id}` : undefined;
    case Types.LogTargetKind.SecretMapping:
      return id ? `/secret-mappings/${id}` : undefined;
    case Types.LogTargetKind.FilesystemProvider:
      return id ? `/filesystem-providers/${id}` : undefined;
    case Types.LogTargetKind.KeyProvider:
      return id ? `/key-providers/${id}` : undefined;
    case Types.LogTargetKind.EncryptionKey:
      return id ? `/encryption-keys/${id}` : undefined;
    case Types.LogTargetKind.Checkpoint:
      return id ? `/checkpoints/${id}` : undefined;
    case Types.LogTargetKind.Policy:
      return id ? `/policies/${id}` : undefined;
    case Types.LogTargetKind.User:
      return id ? `/users/${id}` : undefined;
    case Types.LogTargetKind.Device:
      return id ? `/devices/${id}` : undefined;
    case Types.LogTargetKind.OnboardingKey:
      return id ? `/onboarding-keys/${id}` : undefined;
    // Stored login providers and trusted issuers have pages, which
    // take the Cicada id the record carries. The ones from the Core
    // config are recorded by name: their pages are keyed by an auth
    // id the record does not have, so they link to the Login page
    // listing them.
    case Types.LogTargetKind.LoginProvider:
      return id ? `/login-providers/${id}` : "/logins";
    case Types.LogTargetKind.TrustedIssuer:
      return id ? `/trusted-issuers/${id}` : "/logins";
    // Api keys, their tokens and signing keys only appear on their
    // owner's profile, and recovery keys have no page of their own
    // (the target is named after their device).
    case Types.LogTargetKind.ApiKey:
    case Types.LogTargetKind.ApiToken:
    case Types.LogTargetKind.SigningKey:
    case Types.LogTargetKind.RecoveryKey:
      return undefined;
  }
}

/** Where an actor links: the user / device / onboarding key page.
 * A recovery key has no page (its actor is named after the device
 * it recovered, the id is the key's), so it doesn't link, nor does
 * Core's own work (System). */
export function actorLink(actor: Types.LogActor): string | undefined {
  switch (actor.kind) {
    case Types.ClientType.User:
      return `/users/${actor.id}`;
    case Types.ClientType.Device:
      return `/devices/${actor.id}`;
    case Types.ClientType.OnboardingKey:
      return `/onboarding-keys/${actor.id}`;
    case Types.ClientType.RecoveryKey:
    case Types.ClientType.System:
      return undefined;
  }
}
