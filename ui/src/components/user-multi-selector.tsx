import { useRead, useSelectorSearch } from "@/lib/hooks";
import { MultiSelect, MultiSelectProps } from "@mantine/core";
import { useEffect, useState } from "react";

export interface UserMultiSelectorProps extends Omit<
  MultiSelectProps,
  "data"
> {}

/// Select multiple users. Options are searched server side as
/// the user types.
export default function UserMultiSelector({
  value,
  defaultValue,
  ...props
}: UserMultiSelectorProps) {
  const [search, setSearch] = useState("");
  const { data: users } = useRead("ListUsers", useSelectorSearch(search));

  // Selected values must stay in `data` to keep their name labels
  // while the search narrows the options away from them, so every
  // option ever seen is remembered.
  const [known, setKnown] = useState<Record<string, string>>({});
  useEffect(() => {
    if (users?.length) {
      setKnown((known) => ({
        ...known,
        ...Object.fromEntries(users.map((u) => [u.id, u.username])),
      }));
    }
  }, [users]);
  const options = users?.map((u) => ({ value: u.id, label: u.username }));
  const selectedOnly = (value ?? defaultValue ?? []).filter(
    (id) => !users?.some((u) => u.id === id),
  );

  return (
    <MultiSelect
      placeholder="Select users"
      data={[
        ...(options ?? []),
        ...selectedOnly.map((id) => ({ value: id, label: known[id] ?? id })),
      ]}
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
      searchable
      clearable
      searchValue={search}
      onSearchChange={setSearch}
      value={value}
      defaultValue={defaultValue}
      {...props}
    />
  );
}
