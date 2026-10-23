import { useRead, useSelectorSearch } from "@/lib/hooks";
import {
  MultiSelect,
  type MultiSelectProps,
  TagsInput,
  TagsInputProps,
} from "@mantine/core";
import { useState } from "react";
import { SCROLLING_PILLS } from "@/lib/form";

export interface GroupMultiSelectorProps extends Omit<TagsInputProps, "data"> {
  /**
   * The groups the client may pick: its managed groups for the
   * capability at hand (`managedGroups`), or `"all"` (the default)
   * for any group, new ones included.
   */
  within?: "all" | string[];
}

/// Select multiple groups. Options are searched server side as the
/// user types.
export default function GroupMultiSelector({
  within = "all",
  ...props
}: GroupMultiSelectorProps) {
  if (within !== "all") {
    return <ManagedGroupSelector within={within} {...props} />;
  }
  return <AnyGroupSelector {...props} />;
}

function AnyGroupSelector(props: Omit<TagsInputProps, "data">) {
  const [search, setSearch] = useState("");
  const { data } = useRead("ListGroups", useSelectorSearch(search));
  const groups = data?.map((g) => g.name) ?? [];
  return (
    <TagsInput
      placeholder="Select or create groups"
      data={
        search ? [search, ...groups.filter((name) => name !== search)] : groups
      }
      // Options are already narrowed by the server; filtering them
      // again against the un-debounced input would flash empty.
      filter={({ options }) => options}
      styles={{ ...SCROLLING_PILLS, inputField: { width: 160 } }}
      searchValue={search}
      onSearchChange={(search) => setSearch(search)}
      clearable
      {...props}
    />
  );
}

/**
 * Pick among the client's managed groups alone: no new group, as
 * Core refuses a principal or a policy outside them. A value already
 * holding another group keeps it (it shows, and can be removed).
 */
function ManagedGroupSelector({
  within,
  value,
  defaultValue,
  ...props
}: Omit<TagsInputProps, "data"> & { within: string[] }) {
  const held = value ?? defaultValue ?? [];
  const data = [...new Set([...within, ...held])].sort();
  return (
    <MultiSelect
      placeholder={within.length ? "Select groups" : "No managed groups"}
      data={data}
      searchable
      styles={{ ...SCROLLING_PILLS, inputField: { width: 160 } }}
      clearable
      value={value}
      defaultValue={defaultValue}
      {...(props as Omit<MultiSelectProps, "data">)}
    />
  );
}
