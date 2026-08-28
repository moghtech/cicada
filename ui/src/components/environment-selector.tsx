import { useRead, useSelectorSearch } from "@/lib/hooks";
import {
  Autocomplete,
  AutocompleteProps,
  TagsInput,
  TagsInputProps,
} from "@mantine/core";
import { useState } from "react";

export interface EnvironmentSelectorProps extends Omit<
  AutocompleteProps,
  "data"
> {}

/// Select (or type a new) single secret environment.
/// Options are searched server side as the user types.
export default function EnvironmentSelector({
  onChange,
  ...props
}: EnvironmentSelectorProps) {
  const [search, setSearch] = useState("");
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  const environments = data?.map((e) => e.name) ?? [];
  return (
    <Autocomplete
      placeholder="Select or create environment"
      data={environments}
      // Options are already narrowed by the server; filtering them
      // again against the un-debounced input would flash empty.
      filter={({ options }) => options}
      onChange={(value) => {
        setSearch(value);
        onChange?.(value);
      }}
      {...props}
    />
  );
}

export interface EnvironmentMultiSelectorProps extends Omit<
  TagsInputProps,
  "data"
> {}

/// Select multiple secret environments. Order is preserved,
/// which matters for interpolation (later environments win).
/// Options are searched server side as the user types.
export function EnvironmentMultiSelector(props: EnvironmentMultiSelectorProps) {
  const [search, setSearch] = useState("");
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  const environments = data?.map((e) => e.name) ?? [];
  return (
    <TagsInput
      placeholder="Select or create environments"
      data={
        search
          ? [search, ...environments.filter((name) => name !== search)]
          : environments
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
        inputField: { width: 200 },
      }}
      searchValue={search}
      onSearchChange={(search) => setSearch(search)}
      clearable
      {...props}
    />
  );
}
