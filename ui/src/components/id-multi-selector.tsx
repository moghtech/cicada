import { useRead, useSelectorSearch } from "@/lib/hooks";
import { MultiSelect, MultiSelectProps } from "@mantine/core";
import { Types } from "cicada_client";
import { useEffect, useState } from "react";
import { SCROLLING_PILLS } from "@/lib/form";

export type IdMultiSelectorType =
  | "Device"
  | "EncryptionKey"
  | "Environment"
  | "Filesystem"
  | "OnboardingKey"
  | "User";

/** The list item shape the selector renders as an option. */
type Item =
  | Types.DeviceRecord
  | Types.EncryptionKeyEntity
  | Types.EnvironmentRecord
  | Types.FilesystemRecord
  | Types.OnboardingKeyRecord
  | Types.UserListItem;

interface Resource {
  list: Types.ReadRequest["type"];
  placeholder: string;
  /** The option text. */
  label: (item: Item) => string;
  /** The search input width. */
  inputWidth: number;
}

const RESOURCES: Record<IdMultiSelectorType, Resource> = {
  Device: {
    list: "ListDevices",
    placeholder: "Select devices",
    label: (item) => (item as Types.DeviceRecord).name,
    inputWidth: 160,
  },
  EncryptionKey: {
    list: "ListEncryptionKeys",
    placeholder: "Select encryption keys",
    label: (item) => (item as Types.EncryptionKeyEntity).name,
    inputWidth: 160,
  },
  Environment: {
    list: "ListEnvironments",
    placeholder: "Select environments",
    label: (item) => {
      const environment = item as Types.EnvironmentRecord;
      return environment.path ?? environment.name;
    },
    inputWidth: 120,
  },
  Filesystem: {
    list: "ListFilesystems",
    placeholder: "Select filesystems",
    label: (item) => (item as Types.FilesystemRecord).name,
    inputWidth: 160,
  },
  OnboardingKey: {
    list: "ListOnboardingKeys",
    placeholder: "Select onboarding keys",
    label: (item) => (item as Types.OnboardingKeyRecord).name,
    inputWidth: 160,
  },
  User: {
    list: "ListUsers",
    placeholder: "Select users",
    label: (item) => (item as Types.UserListItem).username,
    inputWidth: 160,
  },
};

export interface IdMultiSelectorProps extends Omit<MultiSelectProps, "data"> {
  type: IdMultiSelectorType;
}

/**
 * Select multiple resources by id, with options searched server
 * side as the user types (eg. policy grants, the logs filters).
 */
export default function IdMultiSelector({
  type,
  value,
  defaultValue,
  ...props
}: IdMultiSelectorProps) {
  const resource = RESOURCES[type];
  const [search, setSearch] = useState("");
  // The request type is only known at runtime (the config table),
  // so the read is untyped and narrowed to Item.
  const { data } = useRead(
    resource.list as "ListEnvironments",
    useSelectorSearch(search),
  );
  const items = data as Item[] | undefined;

  // Selected values must stay in `data` to keep their name labels
  // while the search narrows the options away from them, so every
  // option ever seen is remembered.
  const [known, setKnown] = useState<Record<string, string>>({});
  useEffect(() => {
    if (items?.length) {
      setKnown((known) => ({
        ...known,
        ...Object.fromEntries(
          items.map((item) => [item.id, resource.label(item)]),
        ),
      }));
    }
  }, [items]);
  const options = items?.map((item) => ({
    value: item.id,
    label: resource.label(item),
  }));
  const selectedOnly = (value ?? defaultValue ?? []).filter(
    (id) => !items?.some((item) => item.id === id),
  );

  return (
    <MultiSelect
      placeholder={resource.placeholder}
      data={[
        ...(options ?? []),
        ...selectedOnly.map((id) => ({ value: id, label: known[id] ?? id })),
      ]}
      // Options are already narrowed by the server; filtering them
      // again against the un-debounced input would flash empty.
      filter={({ options }) => options}
      styles={{
        ...SCROLLING_PILLS,
        inputField: { width: resource.inputWidth },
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
