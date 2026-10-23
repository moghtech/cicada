import IdMultiSelector, {
  type IdMultiSelectorType,
} from "@/components/id-multi-selector";
import PathEntriesPicker from "@/components/path-entries-picker";
import { holds, useMyAccess } from "@/lib/access";
import { environmentTree } from "@/lib/environment";
import GroupMultiSelector from "@/components/group-multi-selector";
import {
  areaOf,
  isScopeAll,
  type LackedGrant,
  pathEntry,
  type PolicySubset,
  roleModified,
  roleRef,
  SCOPE_ALL,
  SCOPE_FIELDS,
  type ScopeField,
  scopesInUse,
  verbOf,
} from "@/lib/capabilities";
import { useRead } from "@/lib/hooks";
import {
  Alert,
  Badge,
  type BadgeProps,
  Checkbox,
  Group,
  type GroupProps,
  List,
  SimpleGrid,
  Stack,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { EnableSwitch } from "mogh_ui";
import { type ReactNode, useMemo, useRef } from "react";

/**
 * The catalogs the policy editor offers: the roles (`ListRoles`,
 * built-in and custom) and the capabilities (`ListCapabilities`),
 * both in catalog order, and which capabilities the client holds.
 * Core lets a client grant only what it holds (403 otherwise), so
 * the editor offers the rest disabled. Every client reads the
 * capabilities. The roles take `role:read`: without it the editor
 * shows the roles a policy grants by name.
 */
export function usePolicyCatalog() {
  const access = useMyAccess();
  const rolesReadable = holds(access, "role:read");
  const roles = useRead("ListRoles", {}, { enabled: rolesReadable }).data;
  const capabilities = useRead("ListCapabilities", {}).data;
  return useMemo(
    () => ({
      roles,
      capabilities,
      /** Both catalogs are in: what the roles grant is known too
       * (never, without `role:read`). */
      loaded: !!roles && !!capabilities,
      /** The client may not read the roles (no `role:read`), as
       * opposed to them still loading. */
      rolesUnreadable: access.loaded && !rolesReadable,
      held: (capability: Types.Capability) => holds(access, capability),
    }),
    [roles, capabilities, rolesReadable, access],
  );
}
export type PolicyCatalog = ReturnType<typeof usePolicyCatalog>;

/**
 * The environment tree the policy editor's subset rule reads the
 * subtree entries over ([environmentTree]): a client holding one
 * (`"<id>/*"`) may grant the subtrees at or below it. The client's
 * environments are read for such a client alone: undefined until
 * they are in, and for any other client, which needs no tree.
 */
export function useEnvironmentTree() {
  const access = useMyAccess();
  const subtrees =
    !access.admin &&
    access.grants.some((grant) => (grant.subtrees ?? []).length > 0);
  const environments = useRead(
    "ListEnvironments",
    { limit: 0 },
    { enabled: subtrees },
  ).data;
  return useMemo(
    () =>
      subtrees && environments ? environmentTree(environments) : undefined,
    [subtrees, environments],
  );
}

/** The headings of the capability areas. */
const AREA_LABELS: Record<string, string> = {
  secret: "Secrets",
  file: "Files",
  environment: "Environments",
  mapping: "Secret Mappings",
  filesystem: "Filesystems",
  checkpoint: "Checkpoints",
  encryption_key: "Encryption Keys",
  provider: "Providers",
  device: "Devices",
  onboarding_key: "Onboarding Keys",
  user: "Users",
  policy: "Policies",
  role: "Roles",
  log: "Logs",
  search: "Search",
  count: "Counts",
  health: "Health",
  archive: "Archive",
};
export const areaLabel = (area: string) => AREA_LABELS[area] ?? area;

/** A capability's badge color: names alone gray, reads blue,
 * writes orange (as the access badges). */
export const capabilityColor = (capability: string) => {
  const verb = verbOf(capability);
  return verb === "list" ? "gray" : verb === "read" ? "blue" : "orange";
};

/** Capabilities as badges, in the order given, each with its catalog
 * description as a hint. */
export function CapabilityBadges({
  capabilities,
  catalog,
  empty = "None",
  size = "sm",
  ...props
}: {
  capabilities: Types.Capability[];
  /** The descriptions, when at hand. */
  catalog?: Types.CapabilityEntity[];
  /** Shown without any capability. */
  empty?: string;
  size?: BadgeProps["size"];
} & GroupProps) {
  if (!capabilities.length) {
    return (
      <Text c="dimmed" fz="sm">
        {empty}
      </Text>
    );
  }
  return (
    <Group gap={6} {...props}>
      {capabilities.map((capability) => {
        const description = catalog?.find(
          (entry) => entry.capability === capability,
        )?.description;
        return (
          <Tooltip
            key={capability}
            label={description}
            disabled={!description}
            multiline
            maw={300}
          >
            <Badge
              variant="light"
              color={capabilityColor(capability)}
              size={size}
              tt="none"
            >
              {capability}
            </Badge>
          </Tooltip>
        );
      })}
    </Group>
  );
}

/** The hint of what the client cannot grant. */
const NOT_HELD = "You do not hold it, so you cannot grant it.";

/** The hint of what the client cannot grant on the scopes picked
 * of its kind. */
const notHeldOn = (field: ScopeField) =>
  `You do not hold it on all the ${SCOPE_PICKERS[field].noun} picked below, so you cannot grant it there.`;

/** Why the client may not grant a capability, if it may not: Core
 * refuses to grant more than the client holds. */
export type GrantRefusal = (capability: Types.Capability) => string | undefined;

/** The capabilities the client holds nowhere ([NOT_HELD]). */
const heldRefusal =
  (catalog: PolicyCatalog): GrantRefusal =>
  (capability) =>
    catalog.held(capability) ? undefined : NOT_HELD;

/**
 * Why the client may not add a capability to a policy draft: it
 * holds it nowhere ([NOT_HELD]), or not on all the scopes the draft
 * picked of its kind, where the saved policy does not grant it
 * already (the subset rule, [policySubset]).
 */
export function grantRefusal(
  catalog: PolicyCatalog,
  subset: PolicySubset,
): GrantRefusal {
  return (capability) => {
    if (!catalog.held(capability)) return NOT_HELD;
    const field = subset.lacksOn(capability);
    return field ? notHeldOn(field) : undefined;
  };
}

/**
 * What sets a role apart: "Custom" for a custom role, "Modified" for
 * a built-in role Core no longer keeps at its built-in definition,
 * and with `withBuiltin` "Built-in" for the built-in ones too (the
 * policy editor marks only the exceptions). Spans, so they fit in a
 * label.
 */
export function RoleBadges({
  role,
  withBuiltin,
  size = "sm",
}: {
  role: Pick<Types.RoleEntity, "builtin" | "auto_update">;
  withBuiltin?: boolean;
  size?: BadgeProps["size"];
}) {
  return (
    <>
      {role.builtin ? (
        withBuiltin && (
          <Badge component="span" variant="light" color="gray" size={size}>
            Built-in
          </Badge>
        )
      ) : (
        <Badge component="span" variant="light" size={size}>
          Custom
        </Badge>
      )}
      {roleModified(role) && (
        <Tooltip
          label="Edited: Cicada no longer keeps it at its built-in definition, until it is reset."
          multiline
          maw={300}
        >
          <Badge component="span" variant="light" color="yellow" size={size}>
            Modified
          </Badge>
        </Tooltip>
      )}
    </>
  );
}

/**
 * Pick the roles a policy grants: each with its description and the
 * capabilities it holds. The value holds a built-in role's name and a
 * custom role's id ([roleRef]). A role holding a capability the
 * client may not grant is disabled (Core refuses it), unless the
 * policy holds it already, so it can be removed.
 *
 * A picked role the catalog does not list (every one, without
 * `role:read`) shows by its name in `names`, or else its reference,
 * so it can still be removed.
 */
export function RolePicker({
  value,
  onChange,
  catalog,
  names,
  disabled,
  refusal,
}: {
  value: string[];
  onChange: (roles: string[]) => void;
  catalog: PolicyCatalog;
  /** The picked roles' names by reference: a saved policy's
   * `role_names` ([policyRoleNames]). */
  names?: Record<string, string>;
  disabled?: boolean;
  /** Why a capability may not be granted ([grantRefusal]). Default:
   * the client holds it nowhere. */
  refusal?: GrantRefusal;
}) {
  const refused = refusal ?? heldRefusal(catalog);
  if (!catalog.roles && !catalog.rolesUnreadable) {
    return (
      <Text c="dimmed" fz="sm">
        Loading roles...
      </Text>
    );
  }
  const offered = catalog.roles ?? [];
  const listed = new Set(offered.map(roleRef));
  const unlisted = value.filter((ref) => !listed.has(ref));
  const toggle = (ref: string, on: boolean) =>
    onChange(on ? [...value, ref] : value.filter((picked) => picked !== ref));
  return (
    <Stack gap="md">
      {offered.map((role) => {
        const ref = roleRef(role);
        const checked = value.includes(ref);
        // One reason for the role: a capability held nowhere, else
        // one lacked on the picked scopes.
        const refusals = role.capabilities.map(refused);
        const why =
          refusals.find((refusal) => refusal === NOT_HELD) ??
          refusals.find(Boolean);
        const grantable = !why;
        const description = [role.description, why].filter(Boolean).join(" ");
        return (
          <Stack key={ref} gap={6}>
            <Checkbox
              // The name alone: the badges beside it are no part of it.
              aria-label={role.name}
              label={
                <>
                  {role.name} <RoleBadges role={role} size="xs" />
                </>
              }
              description={description || undefined}
              checked={checked}
              onChange={(e) => toggle(ref, e.currentTarget.checked)}
              // A role the policy holds can always go.
              disabled={disabled || (!checked && !grantable)}
            />
            <CapabilityBadges
              capabilities={role.capabilities}
              catalog={catalog.capabilities}
              size="xs"
              // Under the label, past the checkbox.
              pl={32}
            />
          </Stack>
        );
      })}
      {unlisted.map((ref) => (
        <Checkbox
          key={ref}
          label={names?.[ref] ?? ref}
          checked
          onChange={() => toggle(ref, false)}
          disabled={disabled}
        />
      ))}
      {catalog.rolesUnreadable ? (
        <Text c="dimmed" fz="sm">
          {value.length ? "" : "No roles. "}Listing the roles to grant takes
          role:read.
        </Text>
      ) : (
        !offered.length && (
          <Text c="dimmed" fz="sm">
            No roles to grant.
          </Text>
        )
      )}
    </Stack>
  );
}

/** A saved policy's roles' names by reference, from its
 * index aligned `roles` and `role_names`. */
export function policyRoleNames(
  policy: Pick<Types.PolicyRecord, "roles" | "role_names">,
): Record<string, string> {
  return Object.fromEntries(
    policy.roles.map((ref, i) => [ref, policy.role_names[i] ?? ref]),
  );
}

/**
 * Pick the capabilities a policy (or a role) grants besides its
 * roles', grouped by area, each with its catalog description. A
 * capability the client may not grant is disabled (Core refuses
 * it), unless the value holds it already, so it can be removed. A
 * capability a selected role holds as well says so (where the roles
 * list: they take `role:read`).
 */
export function CapabilityChecklist({
  value,
  onChange,
  roles,
  catalog,
  disabled,
  refusal,
}: {
  value: Types.Capability[];
  onChange: (capabilities: Types.Capability[]) => void;
  /** The roles selected beside, by reference ([roleRef]): their
   * capabilities are marked. */
  roles: string[];
  catalog: PolicyCatalog;
  disabled?: boolean;
  /** Why a capability may not be granted ([grantRefusal]). Default:
   * the client holds it nowhere. */
  refusal?: GrantRefusal;
}) {
  const refused = refusal ?? heldRefusal(catalog);
  const areas = useMemo(() => {
    const areas = new Map<string, Types.CapabilityEntity[]>();
    for (const entry of catalog.capabilities ?? []) {
      areas.set(entry.area, [...(areas.get(entry.area) ?? []), entry]);
    }
    return [...areas.entries()];
  }, [catalog.capabilities]);
  const viaRoles = (capability: Types.Capability) =>
    (catalog.roles ?? [])
      .filter(
        (role) =>
          roles.includes(roleRef(role)) &&
          role.capabilities.includes(capability),
      )
      .map((role) => role.name);

  if (!areas.length) {
    return (
      <Text c="dimmed" fz="sm">
        {catalog.capabilities
          ? "No capabilities to grant."
          : "Loading capabilities..."}
      </Text>
    );
  }
  return (
    <Stack gap="md">
      {areas.map(([area, entries]) => (
        <Stack key={area} gap="xs" role="group" aria-label={areaLabel(area)}>
          <Text fw={500}>{areaLabel(area)}</Text>
          <SimpleGrid
            cols={{ base: 1, xs: 2 }}
            spacing="md"
            verticalSpacing="sm"
          >
            {entries.map((entry) => {
              const checked = value.includes(entry.capability);
              const via = viaRoles(entry.capability);
              const why = refused(entry.capability);
              return (
                <Checkbox
                  key={entry.capability}
                  // The verb shows under its area's heading; the full
                  // name tells the boxes apart.
                  aria-label={entry.capability}
                  label={verbOf(entry.capability)}
                  description={
                    entry.description +
                    (via.length
                      ? ` Also granted by ${via.length === 1 ? "the role" : "the roles"} ${via.join(", ")}.`
                      : "") +
                    (why ? ` ${why}` : "")
                  }
                  checked={checked}
                  onChange={(e) =>
                    onChange(
                      e.currentTarget.checked
                        ? [...value, entry.capability]
                        : value.filter(
                            (capability) => capability !== entry.capability,
                          ),
                    )
                  }
                  disabled={disabled || (!checked && !!why)}
                />
              );
            })}
          </SimpleGrid>
        </Stack>
      ))}
    </Stack>
  );
}

/** How each scope list is picked: by id (the selector of its type),
 * or by group name. `noun` names its items, `one` one of them. */
const SCOPE_PICKERS: Record<
  ScopeField,
  {
    type: IdMultiSelectorType | "Group";
    label: string;
    noun: string;
    one: string;
  }
> = {
  environments: {
    type: "Environment",
    label: "Environments",
    noun: "environments",
    one: "environment",
  },
  filesystems: {
    type: "Filesystem",
    label: "Filesystems",
    noun: "filesystems",
    one: "filesystem",
  },
  encryption_keys: {
    type: "EncryptionKey",
    label: "Encryption Keys",
    noun: "encryption keys",
    one: "encryption key",
  },
  providers: {
    type: "Provider",
    label: "Providers",
    noun: "providers",
    one: "provider",
  },
  managed_groups: {
    type: "Group",
    label: "Managed Groups",
    noun: "groups",
    one: "group",
  },
};

/** What each scope list is for. */
export const SCOPE_DESCRIPTIONS: Record<ScopeField, string> = {
  environments:
    "The environments the environment capabilities apply to: their secrets, mappings and checkpoints, and themselves. A granted environment brings what it inherits from its ancestors, but not its child environments. Everything below an environment (app/*) covers every environment under it, current and future, but not the environment itself: pick both to cover both.",
  filesystems:
    "The filesystems the filesystem capabilities apply to: their files and checkpoints, and themselves. A folder or file inside a filesystem scopes the file capabilities to it: everything below a folder (configs/certs/*) covers its contents, current and future, but not the folder itself, and a path (configs/certs/ca.pem) covers that file or folder alone. The filesystem capabilities apply to whole filesystems only.",
  encryption_keys:
    "The encryption keys the key capabilities apply to. WrapKey / UnwrapKey serves a key while it holds the KMS flag.",
  providers: "The providers the provider capabilities apply to.",
  managed_groups:
    "The groups the user, device, onboarding key and policy write capabilities apply within: they reach a principal or a policy whose groups all fall within these. Admins are never reached.",
};

/** A scope list's label, eg. "Environments". */
export const scopeLabel = (field: ScopeField) => SCOPE_PICKERS[field].label;

/**
 * Pick a policy scope: the ids its capabilities apply to (group
 * names for the managed groups), or every one of the kind, current
 * and future (`["*"]`). The environments offer each environment's
 * subtree too (`"<id>/*"`, shown as `<path>/*`): everything below
 * it. The filesystems take path entries besides the ids
 * ([PathEntriesPicker]): a folder's contents (`"<id>/<path>/*"`) or
 * a node (`"<id>/<path>"`). Under the subset rule (`subset`), only
 * what the client may grant on is offered: the other options show
 * disabled, and the "All" switch shows where it may grant on
 * everything (or to turn a saved `["*"]` off).
 */
export function ScopePicker({
  field,
  value,
  onChange,
  labelled = true,
  description,
  unused,
  disabled,
  withinPortal,
  subset,
  names,
}: {
  field: ScopeField;
  value: string[];
  onChange: (scope: string[]) => void;
  /** Label the selector (off where the caller labels the field). */
  labelled?: boolean;
  description?: string;
  /** No granted capability applies to this scope (it still holds
   * something, so it shows to be cleared). */
  unused?: boolean;
  disabled?: boolean;
  /** The selector dropdown's portal (off inside a popover). */
  withinPortal?: boolean;
  /** Core's subset rule over the policy draft ([policySubset]). */
  subset?: PolicySubset;
  /** The picked entries' names, for those the selector does not
   * list: a saved policy's ([policyScopeNames]). */
  names?: Record<string, string>;
}) {
  const picker = SCOPE_PICKERS[field];
  const limiting = subset?.limiting(field) ?? [];
  const lacked = limiting.join(", ");
  return (
    <AllOrPick
      label={labelled ? picker.label : undefined}
      ariaLabel={picker.label}
      description={description}
      noun={picker.noun}
      allLabel={`All ${picker.noun}`}
      value={value}
      onChange={onChange}
      disabled={disabled}
      offerAll={!subset || subset.mayPickAll(field)}
      selector={(props) =>
        picker.type === "Group" ? (
          <GroupMultiSelector
            {...props}
            // The groups the client may grant on alone (any group,
            // new ones included, where it may grant on every one).
            within={subset?.groupsWithin() ?? "all"}
            comboboxProps={{ withinPortal }}
            w={{ base: "100%", sm: "400" }}
          />
        ) : field === "filesystems" ? (
          // The ids in the selector, the path entries listed below it:
          // both make up the scope.
          <Stack gap="xs">
            <IdMultiSelector
              type={picker.type}
              {...props}
              value={props.value.filter((entry) => !pathEntry(entry))}
              onChange={(ids) =>
                props.onChange([
                  ...ids,
                  ...props.value.filter((entry) => !!pathEntry(entry)),
                ])
              }
              names={names}
              optionDisabled={
                subset && ((entry) => !subset.mayPick(field, entry))
              }
              comboboxProps={{ withinPortal }}
              w={{ base: "100%", sm: "400" }}
            />
            <PathEntriesPicker
              value={props.value}
              onChange={props.onChange}
              names={names}
              disabled={props.disabled}
              subset={subset}
              withinPortal={withinPortal}
            />
          </Stack>
        ) : (
          <IdMultiSelector
            type={picker.type}
            {...props}
            subtrees={field === "environments"}
            names={names}
            optionDisabled={
              subset && ((entry) => !subset.mayPick(field, entry))
            }
            comboboxProps={{ withinPortal }}
            w={{ base: "100%", sm: "400" }}
          />
        )
      }
      note={
        unused
          ? `No granted capability applies to ${picker.noun}: clear them, or grant a capability that does.`
          : limiting.length > 0 &&
            `You can grant only what you hold. The ${picker.noun} you lack ${lacked} on cannot be added.` +
              (field === "environments"
                ? ` Everything below an environment takes ${lacked} on everything below it, or below an environment above it.`
                : field === "filesystems"
                  ? ` A folder or file inside a filesystem takes ${lacked} on the filesystem, on the same path, or on a folder above it.`
                  : "")
      }
    />
  );
}

/** A saved policy's scope entries (ids, the environments' subtree
 * entries and the filesystems' path entries), by the names it
 * resolved for them: what the subset alert and the pickers name them
 * by. */
export function policyScopeNames(
  policy: Pick<
    Types.PolicyRecord,
    | "environments"
    | "environment_names"
    | "filesystems"
    | "filesystem_names"
    | "encryption_keys"
    | "encryption_key_names"
    | "providers"
    | "provider_names"
  >,
): Record<string, string> {
  const pairs = (ids: string[], names: string[]) =>
    ids.map((id, i) => [id, names[i] ?? id] as const);
  return Object.fromEntries([
    ...pairs(policy.environments, policy.environment_names),
    ...pairs(policy.filesystems, policy.filesystem_names),
    ...pairs(policy.encryption_keys, policy.encryption_key_names),
    ...pairs(policy.providers, policy.provider_names),
  ]);
}

/** One capability the client lacks, and on what. */
function lackedLabel(
  { capability, field, lacking }: LackedGrant,
  names: Record<string, string> | undefined,
) {
  if (field === "global") return capability;
  if (lacking === "all") {
    return `${capability} on every ${SCOPE_PICKERS[field].one}`;
  }
  return `${capability} on ${lacking.map((id) => names?.[id] ?? id).join(", ")}`;
}

/**
 * What a policy draft grants beyond what the client holds, which
 * Core refuses (the subset rule, [policySubset]): each capability,
 * and what it is lacked on. An update counts what it adds, or the
 * whole policy once it adds a group or enables it. `names` labels
 * the scope entries ([policyScopeNames]): a subtree entry shows as
 * `<path>/*`, a path entry as `<filesystem>/<path>`. The others show
 * by id.
 */
export function LackedGrantsAlert({
  subset,
  update,
  names,
}: {
  subset: PolicySubset;
  /** The draft edits a saved policy (else it creates one). */
  update?: boolean;
  names?: Record<string, string>;
}) {
  if (!subset.lacks.length) return null;
  return (
    <Alert color="red" title="Grants you do not hold">
      <Stack gap="xs">
        <Text fz="sm">
          {update && subset.whole
            ? "Adding a group or enabling the policy gives all of it to new members, so everything it grants counts. You do not hold:"
            : update
              ? "You can grant only what you hold. This edit adds what you do not hold:"
              : "You can grant only what you hold. You do not hold:"}
        </Text>
        <List fz="sm">
          {subset.lacks.map((lacked) => (
            <List.Item key={`${lacked.capability} ${lacked.field}`}>
              {lackedLabel(lacked, names)}
            </List.Item>
          ))}
        </List>
      </Stack>
    </Alert>
  );
}

/**
 * Pick the groups a policy applies to, or every user (`["*"]`).
 */
export function PolicyGroupsPicker({
  value,
  onChange,
  label,
  description,
  disabled,
  withinPortal,
  within = "all",
}: {
  value: string[];
  onChange: (groups: string[]) => void;
  label?: string;
  description?: string;
  disabled?: boolean;
  /** The selector dropdown's portal (off inside a popover). */
  withinPortal?: boolean;
  /**
   * The groups the client may pick: its managed groups for the
   * policy write at hand (`managedGroups`), or `"all"` (the default)
   * for any group, new ones included, and every user. Core refuses a
   * policy of other groups, and a policy of every user short of
   * every group.
   */
  within?: "all" | string[];
}) {
  return (
    <AllOrPick
      label={label}
      ariaLabel="Groups"
      description={description}
      noun="groups"
      allLabel="All users"
      value={value}
      onChange={onChange}
      disabled={disabled}
      offerAll={within === "all"}
      selector={(props) => (
        <GroupMultiSelector
          {...props}
          within={within}
          comboboxProps={{ withinPortal }}
          w={{ base: "100%", sm: "400" }}
        />
      )}
    />
  );
}

/** What a scope selector takes from [AllOrPick]. */
interface SelectorProps {
  label?: string;
  "aria-label"?: string;
  description?: string;
  value: string[];
  onChange: (value: string[]) => void;
  placeholder: string;
  disabled?: boolean;
}

/**
 * A list picked item by item, or `["*"]` for everything of its kind:
 * the selector, and the "All" switch beside it. Turning the switch
 * off brings back what was picked before it.
 */
function AllOrPick({
  label,
  ariaLabel,
  description,
  noun,
  allLabel,
  value,
  onChange,
  disabled,
  offerAll = true,
  selector,
  note,
}: {
  label?: string;
  /** The selector's name while `label` is unset. */
  ariaLabel: string;
  description?: string;
  /** The items picked, eg. "environments". */
  noun: string;
  /** The switch's label, eg. "All environments". */
  allLabel: string;
  value: string[];
  onChange: (value: string[]) => void;
  disabled?: boolean;
  /** Offer the "All" switch (the default). Without it, the switch
   * shows only while the value holds `["*"]`, so it can go. */
  offerAll?: boolean;
  selector: (props: SelectorProps) => ReactNode;
  note?: ReactNode;
}) {
  const all = isScopeAll(value);
  // What was picked before "All" took over.
  const kept = useRef<string[]>([]);
  return (
    <Stack gap="xs">
      {selector({
        label,
        "aria-label": label ? undefined : ariaLabel,
        description,
        value: all ? [] : value,
        onChange,
        placeholder: all ? allLabel : `Select ${noun}`,
        disabled: disabled || all,
      })}
      {(offerAll || all) && (
        <Group justify="end">
          <EnableSwitch
            label={allLabel}
            checked={all}
            onCheckedChange={(on) => {
              if (on) {
                kept.current = value;
                onChange([SCOPE_ALL]);
              } else {
                onChange(kept.current);
              }
            }}
            disabled={disabled}
            toggleOnEnter
          />
        </Group>
      )}
      {note && (
        <Text c="dimmed" fz="sm">
          {note}
        </Text>
      )}
    </Stack>
  );
}

/** The explicit capabilities lacking a scope of their kind, which
 * Core refuses. */
export function UnscopedAlert({
  capabilities,
  catalog,
}: {
  capabilities: Types.Capability[];
  catalog?: Types.CapabilityEntity[];
}) {
  if (!capabilities.length) return null;
  const inUse = scopesInUse(capabilities, catalog);
  const scopes = SCOPE_FIELDS.filter((field) => inUse[field]).map(
    (field) => SCOPE_PICKERS[field].noun,
  );
  const one = capabilities.length === 1;
  return (
    <Alert color="red" title="Capabilities without a scope">
      {capabilities.join(", ")} {one ? "applies" : "apply"} to nothing. Pick the{" "}
      {scopes.length ? scopes.join(" or ") : "scope"}{" "}
      {one ? "it applies" : "they apply"} to, or remove {one ? "it" : "them"}.
    </Alert>
  );
}

/** What a policy grants (or will, once saved), grouped by area. */
export function EffectiveCapabilities({
  capabilities,
  catalog,
  empty = "Nothing: grant a role or a capability, and the scope it applies to.",
}: {
  capabilities: Types.Capability[];
  catalog?: Types.CapabilityEntity[];
  empty?: string;
}) {
  const areas = useMemo(() => {
    const areas = new Map<string, Types.Capability[]>();
    for (const capability of capabilities) {
      const area = areaOf(capability);
      areas.set(area, [...(areas.get(area) ?? []), capability]);
    }
    return [...areas.entries()];
  }, [capabilities]);
  if (!areas.length) {
    return (
      <Text c="dimmed" fz="sm">
        {empty}
      </Text>
    );
  }
  return (
    <Stack gap="xs">
      {areas.map(([area, capabilities]) => (
        <Group key={area} gap="sm" wrap="nowrap" align="start">
          <Text fz="sm" w={130} style={{ flexShrink: 0 }}>
            {areaLabel(area)}
          </Text>
          <CapabilityBadges capabilities={capabilities} catalog={catalog} />
        </Group>
      ))}
    </Stack>
  );
}
