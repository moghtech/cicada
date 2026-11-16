import {
  coversGroupEntry,
  groupPrefix,
  reachesGroup,
  SCOPE_ALL,
  SUBTREE_SUFFIX,
} from "@/lib/capabilities";
import { SCROLLING_PILLS } from "@/lib/form";
import { useRead, useSelectorSearch } from "@/lib/hooks";
import { searchTerms } from "@/lib/search";
import { TagsInput, type TagsInputProps } from "@mantine/core";
import { useUncontrolled } from "@mantine/hooks";
import { useState } from "react";

export interface GroupMultiSelectorProps extends Omit<TagsInputProps, "data"> {
  /**
   * The groups the client may pick: its managed groups for the
   * capability at hand (`managedGroups`), or `"all"` (the default)
   * for any group, new ones included. A list holds group names,
   * offered as they are, and prefix entries (`"<prefix>/*"`), below
   * which a new group may be typed (`team/eu` below `team/*`).
   */
  within?: "all" | string[];
  /**
   * Take prefix entries too (`"<prefix>/*"`, every group below the
   * prefix): a policy's managed groups. Within a list, one at or
   * below a held prefix entry may be picked (`team/eu/*` below
   * `team/*`), and the held ones are offered. Off, for the groups of
   * a principal or a policy, which Core refuses such a name on.
   */
  prefixes?: boolean;
  /**
   * Take `*` as typed: on a policy it stands for every group (the
   * policy pickers' "All" switch sets it too). Off (the default) for
   * the groups of a user, a device or an onboarding key, which Core
   * refuses it on.
   */
  everyone?: boolean;
}

/**
 * Core's refusal of `name` as a group (`principal_groups` and
 * `policy_groups` in bin/core), in its words, or null: `*` where it
 * stands for no group, a prefix entry (`"<prefix>/*"`) outside a
 * policy's managed groups, and `"/*"`, which names no prefix.
 */
function groupNameRefusal(
  name: string,
  prefixes: boolean,
  everyone: boolean,
): string | null {
  if (name === SCOPE_ALL) {
    return everyone
      ? null
      : "'*' is no group name: on a policy it stands for every user";
  }
  if (!name.endsWith(SUBTREE_SUFFIX)) return null;
  if (!prefixes) {
    return `'${name}' is no group name: in a policy's managed groups '<prefix>/*' stands for every group below the prefix`;
  }
  return groupPrefix(name) === undefined
    ? `'${name}' names no prefix: a prefix entry is '<prefix>/*', every group below the prefix`
    : null;
}

/** Whether `name` holds every term of `search`, as Core's `terms`
 * filter reads a search: case insensitive substrings. */
function matches(name: string, search: string) {
  const lower = name.toLowerCase();
  return searchTerms(search).every((term) =>
    lower.includes(term.toLowerCase()),
  );
}

/**
 * Select multiple groups: those the server lists as the user types,
 * and new names typed in. Within a list of managed groups
 * ([GroupMultiSelectorProps.within]), the named groups are offered,
 * a new group may be typed below a prefix entry, and, with
 * `prefixes`, a prefix entry at or below a held one; a typed value
 * outside them is not added. A value picked already keeps showing
 * (and can be removed) wherever it falls: a saved policy's.
 */
export default function GroupMultiSelector({
  within = "all",
  prefixes = false,
  everyone = false,
  value,
  defaultValue,
  onChange,
  placeholder,
  error,
  ...props
}: GroupMultiSelectorProps) {
  const [search, setSearch] = useState("");
  const [picked, setPicked] = useUncontrolled<string[]>({
    value,
    defaultValue,
    finalValue: [],
    onChange,
  });
  const entries = within === "all" ? undefined : within;
  const held = (entries ?? []).filter(
    (entry) => groupPrefix(entry) !== undefined,
  );
  // Whether `name` may be picked: a name Core takes as a group here
  // ([groupNameRefusal]); within a list a named group or one below a
  // held prefix entry, and a prefix entry at or below a held one.
  const acceptable = (name: string) =>
    !groupNameRefusal(name, prefixes, everyone) &&
    (entries === undefined ||
      (prefixes
        ? coversGroupEntry(entries, name)
        : reachesGroup(entries, name)));
  // The server's groups matching the search: any group to a client
  // picking among every one, those below a held prefix entry to one
  // picking within a list (its named groups are known already).
  const { data } = useRead("ListGroups", useSelectorSearch(search), {
    enabled: entries === undefined || held.length > 0,
  });
  const listed = (data ?? []).map((group) => group.name).filter(acceptable);
  // The list's entries offered: its group names, with `prefixes` its
  // prefix entries too, those matching the search.
  const offered = (entries ?? [])
    .filter((entry) => prefixes || groupPrefix(entry) === undefined)
    .filter((entry) => matches(entry, search))
    .sort();
  const typed = search.trim();
  // Core's words for a typed name it refuses as a group, while typed:
  // the value is not added either way.
  const refusal = typed ? groupNameRefusal(typed, prefixes, everyone) : null;
  const options = [
    ...new Set([
      // The typed value first, where it may be picked.
      ...(typed && acceptable(typed) ? [typed] : []),
      ...offered,
      ...listed,
    ]),
  ];
  return (
    <TagsInput
      placeholder={
        placeholder ??
        (entries === undefined || held.length > 0
          ? "Select or create groups"
          : entries.length
            ? "Select groups"
            : "No managed groups")
      }
      data={options}
      // Options are already narrowed (by the server, and above);
      // filtering them again against the un-debounced input would
      // flash empty.
      filter={({ options }) => options}
      styles={{ ...SCROLLING_PILLS, inputField: { width: 160 } }}
      searchValue={search}
      onSearchChange={setSearch}
      clearable
      value={picked}
      onChange={(next) => {
        // A typed value outside what may be picked is not added; one
        // picked already stays, wherever it falls. Core trims names.
        const accepted = next
          .map((name) => name.trim())
          .filter(
            (name) => !!name && (picked.includes(name) || acceptable(name)),
          );
        if (
          accepted.length !== picked.length ||
          accepted.some((name, i) => name !== picked[i])
        ) {
          setPicked(accepted);
        }
      }}
      {...props}
      error={refusal ?? error}
    />
  );
}
