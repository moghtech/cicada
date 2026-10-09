import { useRead, useSelectorSearch } from "@/lib/hooks";
import { TagsInput, TagsInputProps } from "@mantine/core";
import { useState } from "react";
import { SCROLLING_PILLS } from "@/lib/form";

export interface EnvironmentNameMultiSelectorProps extends Omit<
  TagsInputProps,
  "data"
> {}

/// Select multiple secret environments by PATH (`app/prod`). Order
/// is preserved, which matters for interpolation (later environments
/// win) — interpolation requests and mounts address environments by
/// path. Options are searched server side as the user types.
export default function EnvironmentNameMultiSelector(
  props: EnvironmentNameMultiSelectorProps,
) {
  const [search, setSearch] = useState("");
  const { data } = useRead("ListEnvironments", useSelectorSearch(search));
  const environments = data?.map((e) => e.path ?? e.name) ?? [];
  return (
    <TagsInput
      placeholder="Select environments"
      data={environments}
      // Options are already narrowed by the server; filtering them
      // again against the un-debounced input would flash empty.
      filter={({ options }) => options}
      maw={400}
      styles={{ ...SCROLLING_PILLS, inputField: { maxWidth: 140 } }}
      searchValue={search}
      onSearchChange={(search) => setSearch(search)}
      clearable
      {...props}
    />
  );
}
