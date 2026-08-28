import { useRead, useSelectorSearch } from "@/lib/hooks";
import { MultiSelect, MultiSelectProps } from "@mantine/core";
import { useEffect, useState } from "react";

export interface FilesystemMultiSelectorProps extends Omit<
  MultiSelectProps,
  "data"
> {}

/// Select multiple filesystems. Options are searched server side as
/// the user types.
export default function FilesystemMultiSelector({
  value,
  defaultValue,
  ...props
}: FilesystemMultiSelectorProps) {
  const [search, setSearch] = useState("");
  const { data: filesystems } = useRead(
    "ListFilesystems",
    useSelectorSearch(search),
  );

  // Selected values must stay in `data` to keep their name labels
  // while the search narrows the options away from them, so every
  // option ever seen is remembered.
  const [known, setKnown] = useState<Record<string, string>>({});
  useEffect(() => {
    if (filesystems?.length) {
      setKnown((known) => ({
        ...known,
        ...Object.fromEntries(filesystems.map((f) => [f.id, f.name])),
      }));
    }
  }, [filesystems]);
  const options = filesystems?.map((f) => ({ value: f.id, label: f.name }));
  const selectedOnly = (value ?? defaultValue ?? []).filter(
    (id) => !filesystems?.some((f) => f.id === id),
  );

  return (
    <MultiSelect
      placeholder="Select filesystems"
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
        inputField: { width: 120 },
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
