import EditInModal from "@/components/edit-in-modal";
import {
  areaLabel,
  capabilityColor,
  EffectiveCapabilities,
  type GrantRefusal,
  heldRefusal,
  type PolicyCatalog,
} from "@/components/policy-grants";
import { areaOf, inCatalogOrder, roleRef } from "@/lib/capabilities";
import {
  Badge,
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
 * The catalog entries a search finds: every whitespace separated
 * term of it occurs in the capability's name, its area's label or
 * its description, case aside. A search without a term finds every
 * entry.
 */
export function matchingCapabilities(
  entries: Types.CapabilityEntity[],
  search: string,
): Types.CapabilityEntity[] {
  const terms = search.toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return entries;
  return entries.filter((entry) => {
    const text =
      `${entry.capability} ${areaLabel(entry.area)} ${entry.description}`.toLowerCase();
    return terms.every((term) => text.includes(term));
  });
}

/** `items` by area, in the order given: the areas as they first
 * appear, the items of each as given. */
function byArea<T>(items: T[], areaOf: (item: T) => string): [string, T[]][] {
  const areas = new Map<string, T[]>();
  for (const item of items) {
    const area = areaOf(item);
    areas.set(area, [...(areas.get(area) ?? []), item]);
  }
  return [...areas.entries()];
}

export interface CapabilityPickerProps {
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
}

/**
 * Pick the capabilities a policy (or a role) grants besides its
 * roles': the picked ones read inline, by area, and an Edit button
 * opening the editor ([CapabilityEditor]) in a modal.
 */
export default function CapabilityPicker(props: CapabilityPickerProps) {
  return (
    <EditInModal
      label="Capabilities"
      summary={
        <EffectiveCapabilities
          capabilities={props.value}
          catalog={props.catalog.capabilities}
          empty="None."
        />
      }
      disabled={props.disabled}
      size="1200"
    >
      <CapabilityEditor {...props} />
    </EditInModal>
  );
}

/**
 * The capability picker's editor. The picked ones show on top, by
 * area, each with a button to remove it. Under them the finder lists
 * the catalog by area in a searchable table, each capability with
 * its description and a checkbox to pick it (a search finds the
 * name, the area or the description). A capability the client may
 * not grant is offered disabled (Core refuses it), unless the value
 * holds it already, so it can be removed. A capability a selected
 * role holds as well says so (where the roles list: they take
 * `role:read`).
 */
export function CapabilityEditor({
  value,
  onChange,
  roles,
  catalog,
  disabled,
  refusal,
}: CapabilityPickerProps) {
  const refused = refusal ?? heldRefusal(catalog);
  const [search, setSearch] = useState("");
  const entries = catalog.capabilities;
  const searching = search.trim().length > 0;
  const matching = useMemo(
    () => matchingCapabilities(entries ?? [], search),
    [entries, search],
  );
  const areas = useMemo(
    () => byArea(matching, (entry) => entry.area),
    [matching],
  );
  // The picked ones in catalog order (those the catalog lacks last,
  // as given), by area.
  const picked = useMemo(
    () => byArea(inCatalogOrder(value, entries), areaOf),
    [value, entries],
  );
  const descriptions = useMemo(
    () =>
      new Map(
        (entries ?? []).map((entry) => [entry.capability, entry.description]),
      ),
    [entries],
  );
  const viaRoles = (capability: Types.Capability) =>
    (catalog.roles ?? [])
      .filter(
        (role) =>
          roles.includes(roleRef(role)) &&
          role.capabilities.includes(capability),
      )
      .map((role) => role.name);
  const add = (capability: Types.Capability) =>
    onChange([...value, capability]);
  const remove = (capability: Types.Capability) =>
    onChange(value.filter((picked) => picked !== capability));

  if (!entries?.length) {
    return (
      <Text c="dimmed" fz="sm">
        {entries ? "No capabilities to grant." : "Loading capabilities..."}
      </Text>
    );
  }
  return (
    <Stack gap="md">
      <Stack gap="xs" role="group" aria-label="Selected capabilities">
        <Group gap="xs" align="baseline">
          <Text fw={500}>Selected</Text>
          {value.length > 0 && (
            <Text c="dimmed" fz="sm">
              {value.length}
            </Text>
          )}
        </Group>
        {picked.length ? (
          picked.map(([area, capabilities]) => (
            <Group key={area} gap="sm" wrap="nowrap" align="start">
              <Text fz="sm" w={130} pt={2} style={{ flexShrink: 0 }}>
                {areaLabel(area)}
              </Text>
              <Group gap={6}>
                {capabilities.map((capability) => {
                  const color = capabilityColor(capability);
                  const description = descriptions.get(capability);
                  return (
                    <Tooltip
                      key={capability}
                      label={description}
                      disabled={!description}
                      multiline
                      maw={300}
                    >
                      <Pill
                        withRemoveButton
                        onRemove={() => remove(capability)}
                        // Reachable and named: a pill of a pills input
                        // hides its button, Backspace removing it there.
                        removeButtonProps={{
                          "aria-label": `Remove ${capability}`,
                          "aria-hidden": undefined,
                          tabIndex: 0,
                          disabled,
                        }}
                        disabled={disabled}
                        // As a light badge of the capability's color.
                        bg={`var(--mantine-color-${color}-light)`}
                        c={`var(--mantine-color-${color}-light-color)`}
                      >
                        {capability}
                      </Pill>
                    </Tooltip>
                  );
                })}
              </Group>
            </Group>
          ))
        ) : (
          <Text c="dimmed" fz="sm">
            None. Find capabilities below to add them.
          </Text>
        )}
      </Stack>

      <Stack gap="xs" role="group" aria-label="Find capabilities">
        <Group align="center" gap="md">
          <SearchInput
            aria-label="Search capabilities"
            placeholder="Search by name, area or description"
            value={search}
            onSearch={setSearch}
            w={{ base: "100%", xs: 360 }}
          />
          <Text c="dimmed" fz="sm">
            {searching
              ? `${matching.length} of ${entries.length}`
              : `${entries.length} capabilities`}
          </Text>
        </Group>
        <Box
          style={{
            border: "1px solid var(--mantine-color-default-border)",
            borderRadius: "var(--mantine-radius-sm)",
            overflow: "hidden",
          }}
        >
          <ScrollArea.Autosize mah={360} type="auto" offsetScrollbars="present">
            <Table
              fz="sm"
              verticalSpacing={6}
              highlightOnHover
              aria-label="Capabilities"
            >
              {areas.map(([area, entries]) => (
                <Table.Tbody key={area} aria-label={areaLabel(area)}>
                  <Table.Tr>
                    <Table.Th
                      scope="rowgroup"
                      colSpan={2}
                      // Stays in view while its area scrolls by, with
                      // its row border (sticky cells lose theirs).
                      bg="var(--mantine-color-default-hover)"
                      style={{
                        position: "sticky",
                        top: 0,
                        zIndex: 1,
                        boxShadow: "inset 0 -1px var(--table-border-color)",
                      }}
                    >
                      {areaLabel(area)}
                    </Table.Th>
                  </Table.Tr>
                  {entries.map((entry) => {
                    const checked = value.includes(entry.capability);
                    const via = viaRoles(entry.capability);
                    const why = refused(entry.capability);
                    // A picked capability can always go.
                    const locked = disabled || (!checked && !!why);
                    const toggle = () =>
                      (checked ? remove : add)(entry.capability);
                    return (
                      <Table.Tr
                        key={entry.capability}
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
                                // The checkbox toggles itself.
                                if (
                                  (e.target as HTMLElement).closest("input")
                                ) {
                                  return;
                                }
                                toggle();
                              }
                        }
                      >
                        <Table.Td w={1} style={{ verticalAlign: "top" }}>
                          <Checkbox
                            aria-label={entry.capability}
                            checked={checked}
                            onChange={toggle}
                            disabled={locked}
                          />
                        </Table.Td>
                        <Table.Td>
                          {/* The description beside the name where it
                              fits, else under it (the create forms
                              are narrow). The names' box lines the
                              descriptions up. */}
                          <Group gap="sm" align="start">
                            <Box
                              style={{ flex: "0 0 auto", minWidth: 190 }}
                              pt={2}
                            >
                              <Badge
                                variant="light"
                                color={capabilityColor(entry.capability)}
                                size="sm"
                                tt="none"
                              >
                                {entry.capability}
                              </Badge>
                            </Box>
                            <Text
                              fz="sm"
                              c="dimmed"
                              style={{ flex: "1 1 240px", minWidth: 0 }}
                            >
                              {entry.description +
                                (via.length
                                  ? ` Also granted by ${via.length === 1 ? "the role" : "the roles"} ${via.join(", ")}.`
                                  : "") +
                                (why ? ` ${why}` : "")}
                            </Text>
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
                        No capability matches “{search.trim()}”.
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                </Table.Tbody>
              )}
            </Table>
          </ScrollArea.Autosize>
        </Box>
      </Stack>
    </Stack>
  );
}
