import { useRead } from "@/lib/hooks";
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
export default function EnvironmentSelector(props: EnvironmentSelectorProps) {
  const { data } = useRead("ListEnvironments", {});
  const environments = data?.map((e) => e.name) ?? [];
  return (
    <Autocomplete
      placeholder="Select or create environment"
      data={environments}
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
export function EnvironmentMultiSelector(props: EnvironmentMultiSelectorProps) {
  const { data } = useRead("ListEnvironments", {});
  const environments = data?.map((e) => e.name) ?? [];
  const [search, setSearch] = useState("");
  return (
    <TagsInput
      placeholder="Select or create environments"
      data={
        search
          ? [search, ...environments.filter((name) => name !== search)]
          : environments
      }
      styles={{ inputField: { width: 150 } }}
      miw="max-content"
      searchValue={search}
      onSearchChange={(search) => setSearch(search)}
      clearable
      {...props}
    />
  );
}
