import EditInModal from "@/components/edit-in-modal";
import {
  CapabilityBadges,
  type GrantRefusal,
  heldRefusal,
  NOT_HELD,
  type PolicyCatalog,
  RoleBadges,
} from "@/components/policy-grants";
import { roleRef } from "@/lib/capabilities";
import {
  Box,
  Checkbox,
  Group,
  Pill,
  ScrollArea,
  Stack,
  Table,
  Text,
  Tooltip,
} from "@mantine/core";
import { Types } from "cicada_client";
import { SearchInput } from "mogh_ui";
import { useMemo, useState } from "react";

/**
 * The roles a search finds: every whitespace separated term of it
 * occurs in the role's name, its description, a capability it holds
 * or its kind (built-in, custom), case aside. A search without a
 * term finds every role.
 */
export function matchingRoles(
  roles: Types.RoleEntity[],
  search: string,
): Types.RoleEntity[] {
  const terms = search.toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return roles;
  return roles.filter((role) => {
    const text =
      `${role.name} ${role.description} ${role.capabilities.join(" ")} ${role.builtin ? "built-in" : "custom"}`.toLowerCase();
    return terms.every((term) => text.includes(term));
  });
}

/** The finder's groups: the built-in roles, then the custom ones. */
const KINDS = [
  { label: "Built-in", of: (role: Types.RoleEntity) => role.builtin },
  { label: "Custom", of: (role: Types.RoleEntity) => !role.builtin },
];

/** How many of a role's capabilities the finder shows: the rest
 * fold into a count, named on hover. */
const SHOWN_CAPABILITIES = 3;

export interface RolePickerProps {
  /** The picked roles: a built-in role's name, a custom role's id
   * ([roleRef]). */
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
}

/**
 * Pick the roles a policy grants: the picked ones read inline by
 * name, and an Edit button opening the editor ([RoleEditor]) in a
 * modal.
 */
export default function RolePicker(props: RolePickerProps) {
  return (
    <EditInModal
      label="Roles"
      summary={<PickedRoles {...props} />}
      disabled={props.disabled}
      size="1200"
    >
      <RoleEditor {...props} />
    </EditInModal>
  );
}

/** The picked roles by name (a role the catalog does not list by its
 * name in `names`, else its reference), each with its description
 * as a hint. */
function PickedRoles({
  value,
  catalog,
  names,
}: Pick<RolePickerProps, "value" | "catalog" | "names">) {
  const byRef = useMemo(
    () => new Map((catalog.roles ?? []).map((role) => [roleRef(role), role])),
    [catalog.roles],
  );
  if (!value.length) {
    return (
      <Text c="dimmed" fz="sm">
        None.
      </Text>
    );
  }
  return (
    <Group gap={6}>
      {value.map((ref) => {
        const role = byRef.get(ref);
        return (
          <Tooltip
            key={ref}
            label={role?.description}
            disabled={!role?.description}
            multiline
            maw={300}
          >
            <Pill>{role?.name ?? names?.[ref] ?? ref}</Pill>
          </Tooltip>
        );
      })}
    </Group>
  );
}

/**
 * The role picker's editor. The picked ones show on top, each with
 * a button to remove it. Under them the finder lists the roles in a
 * searchable table, built-in and custom, each with its description
 * and the capabilities it holds (a search finds the name, the
 * description or a capability). A role holding a capability the
 * client may not grant is offered disabled (Core refuses it), unless
 * the value holds it already, so it can be removed.
 *
 * A picked role the catalog does not list (every one, without
 * `role:read`) shows by its name in `names`, or else its reference,
 * so it can still be removed.
 */
export function RoleEditor({
  value,
  onChange,
  catalog,
  names,
  disabled,
  refusal,
}: RolePickerProps) {
  const refused = refusal ?? heldRefusal(catalog);
  const [search, setSearch] = useState("");
  const offered = useMemo(() => catalog.roles ?? [], [catalog.roles]);
  const byRef = useMemo(
    () => new Map(offered.map((role) => [roleRef(role), role])),
    [offered],
  );
  const searching = search.trim().length > 0;
  const matching = useMemo(
    () => matchingRoles(offered, search),
    [offered, search],
  );
  const kinds = useMemo(
    () =>
      KINDS.map((kind) => ({
        ...kind,
        roles: matching.filter(kind.of),
      })).filter((kind) => kind.roles.length > 0),
    [matching],
  );
  const add = (ref: string) => onChange([...value, ref]);
  const remove = (ref: string) =>
    onChange(value.filter((picked) => picked !== ref));

  if (!catalog.roles && !catalog.rolesUnreadable) {
    return (
      <Text c="dimmed" fz="sm">
        Loading roles...
      </Text>
    );
  }
  return (
    <Stack gap="md">
      <Stack gap="xs" role="group" aria-label="Selected roles">
        <Group gap="xs" align="baseline">
          <Text fw={500}>Selected</Text>
          {value.length > 0 && (
            <Text c="dimmed" fz="sm">
              {value.length}
            </Text>
          )}
        </Group>
        {value.length ? (
          <Group gap={6}>
            {value.map((ref) => {
              const role = byRef.get(ref);
              const name = role?.name ?? names?.[ref] ?? ref;
              return (
                <Tooltip
                  key={ref}
                  label={role?.description}
                  disabled={!role?.description}
                  multiline
                  maw={300}
                >
                  <Pill
                    withRemoveButton
                    onRemove={() => remove(ref)}
                    // Reachable and named: a pill of a pills input
                    // hides its button, Backspace removing it there.
                    removeButtonProps={{
                      "aria-label": `Remove ${name}`,
                      "aria-hidden": undefined,
                      tabIndex: 0,
                      disabled,
                    }}
                    disabled={disabled}
                  >
                    {name}
                  </Pill>
                </Tooltip>
              );
            })}
          </Group>
        ) : (
          <Text c="dimmed" fz="sm">
            {catalog.rolesUnreadable
              ? "None."
              : "None. Find roles below to add them."}
          </Text>
        )}
      </Stack>

      {catalog.rolesUnreadable ? (
        <Text c="dimmed" fz="sm">
          Listing the roles to grant takes role:read.
        </Text>
      ) : !offered.length ? (
        <Text c="dimmed" fz="sm">
          No roles to grant.
        </Text>
      ) : (
        <Stack gap="xs" role="group" aria-label="Find roles">
          <Group align="center" gap="md">
            <SearchInput
              aria-label="Search roles"
              placeholder="Search by name, description or capability"
              value={search}
              onSearch={setSearch}
              w={{ base: "100%", xs: 360 }}
            />
            <Text c="dimmed" fz="sm">
              {searching
                ? `${matching.length} of ${offered.length}`
                : `${offered.length} roles`}
            </Text>
          </Group>
          <Box
            style={{
              border: "1px solid var(--mantine-color-default-border)",
              borderRadius: "var(--mantine-radius-sm)",
              overflow: "hidden",
            }}
          >
            <ScrollArea.Autosize
              mah={360}
              type="auto"
              offsetScrollbars="present"
            >
              <Table
                fz="sm"
                verticalSpacing={6}
                highlightOnHover
                aria-label="Roles"
              >
                {kinds.map((kind) => (
                  <Table.Tbody key={kind.label} aria-label={kind.label}>
                    <Table.Tr>
                      <Table.Th
                        scope="rowgroup"
                        colSpan={2}
                        // Stays in view while its roles scroll by,
                        // with its row border (sticky cells lose
                        // theirs).
                        bg="var(--mantine-color-default-hover)"
                        style={{
                          position: "sticky",
                          top: 0,
                          zIndex: 1,
                          boxShadow: "inset 0 -1px var(--table-border-color)",
                        }}
                      >
                        {kind.label}
                      </Table.Th>
                    </Table.Tr>
                    {kind.roles.map((role) => {
                      const ref = roleRef(role);
                      const checked = value.includes(ref);
                      // One reason for the role: a capability held
                      // nowhere, else one lacked on the picked
                      // scopes.
                      const refusals = role.capabilities.map(refused);
                      const why =
                        refusals.find((refusal) => refusal === NOT_HELD) ??
                        refusals.find(Boolean);
                      // A picked role can always go.
                      const locked = disabled || (!checked && !!why);
                      const toggle = () => (checked ? remove : add)(ref);
                      return (
                        <Table.Tr
                          key={ref}
                          bg={
                            checked
                              ? "var(--mantine-primary-color-light)"
                              : undefined
                          }
                          style={{ cursor: locked ? undefined : "pointer" }}
                          onClick={
                            locked
                              ? undefined
                              : (e) => {
                                  // The checkbox toggles itself; the
                                  // count of folded capabilities
                                  // opens its names.
                                  if (
                                    (e.target as HTMLElement).closest(
                                      "input, button",
                                    )
                                  ) {
                                    return;
                                  }
                                  toggle();
                                }
                          }
                        >
                          <Table.Td w={1} style={{ verticalAlign: "top" }}>
                            <Checkbox
                              // The name alone: the badges beside it
                              // are no part of it.
                              aria-label={role.name}
                              checked={checked}
                              onChange={toggle}
                              disabled={locked}
                            />
                          </Table.Td>
                          <Table.Td>
                            {/* The description and the capabilities
                                beside the name where they fit, else
                                under it (the create forms are
                                narrow). The names' box lines them
                                up. */}
                            <Group gap="sm" align="start">
                              <Box style={{ flex: "0 0 auto", minWidth: 190 }}>
                                <Group gap={6} wrap="nowrap">
                                  <Text fz="sm" fw={500}>
                                    {role.name}
                                  </Text>
                                  <RoleBadges role={role} size="xs" />
                                </Group>
                              </Box>
                              <Stack
                                gap={4}
                                style={{ flex: "1 1 240px", minWidth: 0 }}
                              >
                                <Text fz="sm" c="dimmed">
                                  {[role.description, why]
                                    .filter(Boolean)
                                    .join(" ")}
                                </Text>
                                <CapabilityBadges
                                  capabilities={role.capabilities}
                                  catalog={catalog.capabilities}
                                  size="xs"
                                  limit={SHOWN_CAPABILITIES}
                                />
                              </Stack>
                            </Group>
                          </Table.Td>
                        </Table.Tr>
                      );
                    })}
                  </Table.Tbody>
                ))}
                {!matching.length && (
                  <Table.Tbody>
                    <Table.Tr>
                      <Table.Td colSpan={2}>
                        <Text c="dimmed" fz="sm">
                          No role matches “{search.trim()}”.
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                  </Table.Tbody>
                )}
              </Table>
            </ScrollArea.Autosize>
          </Box>
        </Stack>
      )}
    </Stack>
  );
}
