import { cicada_client, useRead, useSelectorSearch } from "@/lib/hooks";
import {
  MultiSelect,
  MultiSelectProps,
  Select,
  SelectProps,
  TagsInput,
  TagsInputProps,
} from "@mantine/core";
import { useQueries } from "@tanstack/react-query";
import { useState } from "react";

export interface EnvironmentSelectorProps extends Omit<
  SelectProps,
  "data"
> {}

/// Select a single secret environment (by id).
/// Options are searched server side as the user types.
export default function EnvironmentSelector({
  value,
  defaultValue,
  onChange,
  ...props
}: EnvironmentSelectorProps) {
  const [search, setSearch] = useState("");
  // Options come name-ordered and searched from the server.
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  // Track the selection locally so uncontrolled usage (defaultValue)
  // still knows which id needs its label resolved.
  const [internal, setInternal] = useState<string | null>(
    defaultValue ?? null,
  );
  const selected = value !== undefined ? value : internal;
  // Resolved by id, so the label holds while the search narrows
  // the options away from the selected environment.
  const selectedEnvironment = useRead(
    "GetEnvironment",
    { environment: selected! },
    { enabled: !!selected },
  ).data;
  const options = new Map((data ?? []).map((e) => [e.id, e.name]));
  if (selected && !options.has(selected)) {
    options.set(selected, selectedEnvironment?.name ?? selected);
  }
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
      value={value}
      defaultValue={defaultValue}
      onChange={(id, option) => {
        setInternal(id);
        onChange?.(id, option);
      }}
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
export function EnvironmentMultiSelector({
  value,
  defaultValue,
  onChange,
  ...props
}: EnvironmentMultiSelectorProps) {
  const [search, setSearch] = useState("");
  // Options come name-ordered and searched from the server.
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  // Track the selection locally so uncontrolled usage (defaultValue)
  // still knows which ids need their labels resolved.
  const [internal, setInternal] = useState<string[]>(defaultValue ?? []);
  const selected = value ?? internal;
  // Resolved by id, so the pill labels hold while the search
  // narrows the options away from the selected environments.
  const selectedEnvironments = useQueries({
    queries: selected.map((id) => ({
      queryKey: ["GetEnvironment", { environment: id }],
      queryFn: () =>
        cicada_client().read("GetEnvironment", { environment: id }),
    })),
  });
  const options = new Map((data ?? []).map((e) => [e.id, e.name]));
  selected.forEach((id, i) => {
    if (!options.has(id)) {
      options.set(id, selectedEnvironments[i]?.data?.name ?? id);
    }
  });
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
      value={value}
      defaultValue={defaultValue}
      onChange={(ids) => {
        setInternal(ids);
        onChange?.(ids);
      }}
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
