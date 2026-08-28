import { useRead, useSelectorSearch } from "@/lib/hooks";
import { TagsInput, TagsInputProps } from "@mantine/core";
import { useState } from "react";

export interface GroupMultiSelectorProps extends Omit<TagsInputProps, "data"> {}

/// Select multiple groups. Options are searched server side as the
/// user types.
export default function GroupMultiSelector(props: GroupMultiSelectorProps) {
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
      styles={{
        pillsList: {
          flexWrap: "nowrap",
          overflowX: "auto",
          scrollbarWidth: "none",
        },
        pill: { flexShrink: 0 },
        inputField: { width: 160 },
      }}
      searchValue={search}
      onSearchChange={(search) => setSearch(search)}
      clearable
      {...props}
    />
  );
}
