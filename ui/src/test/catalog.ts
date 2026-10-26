import { Types } from "cicada_client";
import catalog from "../../../terraform/internal/provider/capabilities.json";

/**
 * The capability catalog as `ListCapabilities` serves it, in catalog
 * order: the file the Rust catalog test writes from the `Capability`
 * enum (`terraform/internal/provider/capabilities.json`), so the
 * fixture follows the code.
 */
export const CAPABILITIES = catalog as Types.CapabilityEntity[];

/** When the fixture roles were created and last updated. */
const AT = "2026-10-21T10:00:00Z";

/** A built-in role kept at its definition, as `ListRoles` serves it:
 * granted by its name, which its id differs from. */
const builtin = (
  role: Pick<
    Types.RoleEntity,
    "name" | "description" | "includes" | "capabilities"
  >,
): Types.RoleEntity => ({
  id: `role_builtin_${role.name}`,
  builtin: true,
  auto_update: true,
  policies: [],
  created_at: AT,
  updated_at: AT,
  ...role,
});

/** Some of the built-in roles as `ListRoles` serves them (as
 * `client/rs/src/entities/role.rs` defines them): their
 * capabilities flattened, in catalog order. */
export const ROLES: Types.RoleEntity[] = [
  builtin({
    name: "base",
    description:
      "What every user needs to find their way: the names of providers, encryption keys, and users, search, the dashboard counts and health, and the archive overview, each within what the other capabilities show.",
    includes: [],
    capabilities: [
      "encryption_key:list",
      "provider:list",
      "user:list",
      "search:read",
      "count:read",
      "health:read",
      "archive:list",
    ] as Types.Capability[],
  }),
  builtin({
    name: "reader",
    description: "Read secret values and file contents.",
    includes: [],
    capabilities: ["secret:read", "file:read"] as Types.Capability[],
  }),
  builtin({
    name: "editor",
    description: "Read and update existing secrets and files.",
    includes: ["reader"],
    capabilities: [
      "secret:read",
      "secret:update",
      "file:read",
      "file:update",
    ] as Types.Capability[],
  }),
  builtin({
    name: "writer",
    description:
      "Read, create, update, rename, move, archive, and restore secrets and files.",
    includes: ["editor"],
    capabilities: [
      "secret:read",
      "secret:create",
      "secret:update",
      "secret:rename",
      "secret:move",
      "secret:delete",
      "secret:restore",
      "file:read",
      "file:create",
      "file:update",
      "file:rename",
      "file:move",
      "file:delete",
      "file:restore",
    ] as Types.Capability[],
  }),
  builtin({
    name: "maintainer",
    description:
      "Everything a writer does, plus managing the environments, filesystems, secret mappings, and checkpoints. Nothing is purged.",
    includes: ["writer"],
    capabilities: [
      "secret:read",
      "secret:create",
      "secret:update",
      "secret:rename",
      "secret:move",
      "secret:delete",
      "secret:restore",
      "file:read",
      "file:create",
      "file:update",
      "file:rename",
      "file:move",
      "file:delete",
      "file:restore",
      "environment:create",
      "environment:update",
      "environment:rename",
      "environment:move",
      "environment:attach",
      "environment:delete",
      "environment:restore",
      "mapping:create",
      "mapping:update",
      "mapping:move",
      "mapping:delete",
      "filesystem:create",
      "filesystem:update",
      "filesystem:rename",
      "filesystem:source",
      "filesystem:delete",
      "filesystem:restore",
      "checkpoint:update",
      "checkpoint:delete",
    ] as Types.Capability[],
  }),
  builtin({
    name: "kms-user",
    description: "Use encryption keys through WrapKey / UnwrapKey.",
    includes: [],
    capabilities: ["encryption_key:wrap"] as Types.Capability[],
  }),
  builtin({
    name: "user-manager",
    description: "Manage the users without admin.",
    includes: [],
    capabilities: [
      "user:read",
      "user:create",
      "user:update",
      "user:session",
      "user:credential",
      "user:delete",
    ] as Types.Capability[],
  }),
  builtin({
    name: "auditor",
    description:
      "Read the audit log and the metadata of every entity, never secret values or file contents.",
    includes: [],
    capabilities: [
      "secret:list",
      "file:list",
      "environment:list",
      "mapping:list",
      "filesystem:list",
      "encryption_key:read",
      "provider:read",
      "device:read",
      "onboarding_key:read",
      "user:read",
      "policy:read",
      "role:read",
      "log:read",
      "search:read",
      "count:read",
      "health:read",
      "archive:list",
    ] as Types.Capability[],
  }),
];

/** A custom role, granted by its id: what a deployer needs, granted
 * by one policy. */
export const CUSTOM_ROLE: Types.RoleEntity = {
  id: "role_01jdeployers",
  name: "deployers",
  description: "Read and create secrets.",
  builtin: false,
  auto_update: false,
  includes: [],
  capabilities: ["secret:read", "secret:create"] as Types.Capability[],
  policies: ["pol-deploy"],
  created_at: AT,
  updated_at: AT,
};
