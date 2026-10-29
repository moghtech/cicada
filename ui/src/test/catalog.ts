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
    description: "Use search, the dashboard, and the archive overview.",
    includes: [],
    capabilities: [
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
    capabilities: [
      "secret:list",
      "secret:read",
      "file:list",
      "file:read",
      "environment:list",
      "mapping:list",
      "filesystem:list",
    ] as Types.Capability[],
  }),
  builtin({
    name: "editor",
    description: "Read and update existing secrets and files.",
    includes: ["reader"],
    capabilities: [
      "secret:list",
      "secret:read",
      "secret:update",
      "file:list",
      "file:read",
      "file:update",
      "environment:list",
      "mapping:list",
      "filesystem:list",
    ] as Types.Capability[],
  }),
  builtin({
    name: "writer",
    description:
      "Read, create, update, rename, move, archive, and restore secrets and files.",
    includes: ["editor"],
    capabilities: [
      "secret:list",
      "secret:read",
      "secret:create",
      "secret:update",
      "secret:rename",
      "secret:move",
      "secret:delete",
      "secret:restore",
      "file:list",
      "file:read",
      "file:create",
      "file:update",
      "file:rename",
      "file:move",
      "file:delete",
      "file:restore",
      "environment:list",
      "mapping:list",
      "filesystem:list",
    ] as Types.Capability[],
  }),
  builtin({
    name: "environment-manager",
    description:
      "Manage environments and secret mappings. Does not include purging or access to secret values.",
    includes: [],
    capabilities: [
      "environment:list",
      "environment:create",
      "environment:update",
      "environment:rename",
      "environment:move",
      "environment:attach",
      "environment:delete",
      "environment:restore",
      "mapping:list",
      "mapping:create",
      "mapping:update",
      "mapping:move",
      "mapping:delete",
      "encryption_key:list",
      "encryption_key:attach",
      "provider:list",
      "provider:attach",
    ] as Types.Capability[],
  }),
  builtin({
    name: "filesystem-manager",
    description:
      "Manage filesystems. Does not include purging or access to file contents.",
    includes: [],
    capabilities: [
      "filesystem:list",
      "filesystem:create",
      "filesystem:update",
      "filesystem:rename",
      "filesystem:source",
      "filesystem:delete",
      "filesystem:restore",
      "encryption_key:list",
      "encryption_key:attach",
      "provider:list",
      "provider:attach",
    ] as Types.Capability[],
  }),
  builtin({
    name: "checkpoint-manager",
    description:
      "Manage the checkpoints of secrets and files. Does not include access to secret values or file contents.",
    includes: [],
    capabilities: [
      "secret:list",
      "file:list",
      "environment:list",
      "filesystem:list",
      "checkpoint:update",
      "checkpoint:delete",
    ] as Types.Capability[],
  }),
  builtin({
    name: "data-manager",
    description:
      "Manage secrets, files, environments, filesystems, secret mappings, and checkpoints. Includes full read / write access to secret values and file contents. Does not include purging.",
    includes: [
      "writer",
      "environment-manager",
      "filesystem-manager",
      "checkpoint-manager",
    ],
    capabilities: [
      "secret:list",
      "secret:read",
      "secret:create",
      "secret:update",
      "secret:rename",
      "secret:move",
      "secret:delete",
      "secret:restore",
      "file:list",
      "file:read",
      "file:create",
      "file:update",
      "file:rename",
      "file:move",
      "file:delete",
      "file:restore",
      "environment:list",
      "environment:create",
      "environment:update",
      "environment:rename",
      "environment:move",
      "environment:attach",
      "environment:delete",
      "environment:restore",
      "mapping:list",
      "mapping:create",
      "mapping:update",
      "mapping:move",
      "mapping:delete",
      "filesystem:list",
      "filesystem:create",
      "filesystem:update",
      "filesystem:rename",
      "filesystem:source",
      "filesystem:delete",
      "filesystem:restore",
      "checkpoint:update",
      "checkpoint:delete",
      "encryption_key:list",
      "encryption_key:attach",
      "provider:list",
      "provider:attach",
    ] as Types.Capability[],
  }),
  builtin({
    name: "key-manager",
    description:
      "Manage encryption keys. Does not include purging, key custody, or use through WrapKey / UnwrapKey.",
    includes: [],
    capabilities: [
      "encryption_key:list",
      "encryption_key:read",
      "encryption_key:create",
      "encryption_key:update",
      "encryption_key:rename",
      "encryption_key:initialize",
      "encryption_key:uninitialize",
      "encryption_key:rotate",
      "encryption_key:attach",
      "encryption_key:delete",
      "encryption_key:restore",
    ] as Types.Capability[],
  }),
  builtin({
    name: "user-manager",
    description: "Manage users. Does not include admins.",
    includes: [],
    capabilities: [
      "user:list",
      "user:read",
      "user:create",
      "user:update",
      "user:assign",
      "user:session",
      "user:credential",
      "user:delete",
    ] as Types.Capability[],
  }),
  builtin({
    name: "auditor",
    description:
      "Read the audit log and the metadata of every entity. Does not include access to secret values or file contents.",
    includes: ["base"],
    capabilities: [
      "secret:list",
      "file:list",
      "environment:list",
      "mapping:list",
      "filesystem:list",
      "encryption_key:list",
      "encryption_key:read",
      "provider:list",
      "provider:read",
      "device:list",
      "device:read",
      "onboarding_key:list",
      "onboarding_key:read",
      "user:list",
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
