import { useRead, useSelectorSearch } from "@/lib/hooks";
import { MultiSelect, MultiSelectProps } from "@mantine/core";
import { useEffect, useState } from "react";

export interface DeviceMultiSelectorProps extends Omit<
  MultiSelectProps,
  "data"
> {}

/// Select multiple devices. Options are searched server side as
/// the user types.
export default function DeviceMultiSelector({
  value,
  defaultValue,
  ...props
}: DeviceMultiSelectorProps) {
  const [search, setSearch] = useState("");
  const { data: devices } = useRead("ListDevices", useSelectorSearch(search));

  // Selected values must stay in `data` to keep their name labels
  // while the search narrows the options away from them, so every
  // option ever seen is remembered.
  const [known, setKnown] = useState<Record<string, string>>({});
  useEffect(() => {
    if (devices?.length) {
      setKnown((known) => ({
        ...known,
        ...Object.fromEntries(devices.map((d) => [d.id, d.name])),
      }));
    }
  }, [devices]);
  const options = devices?.map((d) => ({ value: d.id, label: d.name }));
  const selectedOnly = (value ?? defaultValue ?? []).filter(
    (id) => !devices?.some((d) => d.id === id),
  );

  return (
    <MultiSelect
      placeholder="Select devices"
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
