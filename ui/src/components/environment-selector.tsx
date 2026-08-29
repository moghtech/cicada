import { useRead, useSelectorSearch } from "@/lib/hooks";
import {
  MultiSelect,
  MultiSelectProps,
  Select,
  SelectProps,
  TagsInput,
  TagsInputProps,
} from "@mantine/core";
import { useState } from "react";

export interface EnvironmentSelectorProps extends Omit<
  SelectProps,
  "data"
> {}

/// Select a single secret environment (by id).
/// Options are searched server side as the user types.
export default function EnvironmentSelector(
  props: EnvironmentSelectorProps,
) {
  const [search, setSearch] = useState("");
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  // The selected environment may not match the current search: keep
  // it in the option list so the Select can render its label.
  const { data: all } = useRead("ListEnvironments", { limit: 0 });
  const options = new Map(
    [...(all ?? []), ...(data ?? [])].map((e) => [e.id, e.name]),
  );
  return (
    <Select
      placeholder="Select environment"
      data={[...options].map(([value, label]) => ({ value, label }))}
      // Options are already narrowed by the server; filtering them
      // again against the un-debounced input would flash empty.
      filter={({ options }) => options}
      searchable
      searchValue={search}
      onSearchChange={setSearch}
      {...props}
    />
  );
}

export interface EnvironmentMultiSelectorProps extends Omit<
  MultiSelectProps,
  "data"
> {}

/// Select multiple secret environments (by id), eg. the secrets
/// list filter and policy grants.
/// Options are searched server side as the user types.
export function EnvironmentMultiSelector(
  props: EnvironmentMultiSelectorProps,
) {
  const [search, setSearch] = useState("");
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  const { data: all } = useRead("ListEnvironments", { limit: 0 });
  const options = new Map(
    [...(all ?? []), ...(data ?? [])].map((e) => [e.id, e.name]),
  );
  return (
    <MultiSelect
      placeholder="Select environments"
      data={[...options].map(([value, label]) => ({ value, label }))}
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
      searchValue={search}
      onSearchChange={setSearch}
      clearable
      {...props}
    />
  );
}

export interface EnvironmentNameMultiSelectorProps extends Omit<
  TagsInputProps,
  "data"
> {}

/// Select multiple secret environments by NAME. Order is preserved,
/// which matters for interpolation (later environments win) —
/// interpolation requests and mounts address environments by name.
/// Options are searched server side as the user types.
export function EnvironmentNameMultiSelector(
  props: EnvironmentNameMultiSelectorProps,
) {
  const [search, setSearch] = useState("");
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  const environments = data?.map((e) => e.name) ?? [];
  return (
    <TagsInput
      placeholder="Select environments"
      data={environments}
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
      searchValue={search}
      onSearchChange={(search) => setSearch(search)}
      clearable
      {...props}
    />
  );
}
