import { useRead, useSelectorSearch } from "@/lib/hooks";
import {
  CheckIcon,
  type ComboboxItem,
  type ComboboxLikeRenderOptionInput,
  MultiSelect,
  MultiSelectProps,
  Text,
} from "@mantine/core";
import { Types } from "cicada_client";
import { useEffect, useState } from "react";
import { SCROLLING_PILLS } from "@/lib/form";
import { allows, useMyAccess } from "@/lib/access";
import {
  type CapabilityName,
  SUBTREE_SUFFIX,
  subtreeAnchor,
  subtreeEntry,
} from "@/lib/capabilities";

export type IdMultiSelectorType =
  | "Device"
  | "EncryptionKey"
  | "Environment"
  | "Filesystem"
  | "OnboardingKey"
  | "Provider"
  | "User";

/** The list item shape the selector renders as an option. */
type Item =
  | Types.DeviceRecord
  | Types.EncryptionKeyEntity
  | Types.EnvironmentRecord
  | Types.FilesystemRecord
  | Types.OnboardingKeyRecord
  | Types.ProviderRecord
  | Types.UserListItem;

interface Resource {
  list: Types.ReadRequest["type"];
  placeholder: string;
  /** The option text. */
  label: (item: Item) => string;
  /** The search input width. */
  inputWidth: number;
  /** The capability a pick referencing the resource takes (see
   * `attaches`). */
  attach?: CapabilityName;
  /**
   * Read every match rather than the selector page: the options are
   * filtered here (`attaches`, `excludeIds`), and a filter over the
   * first page would hide the matches past it (keys and providers
   * are few), as ResourceSelector does.
   */
  all?: boolean;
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
    attach: "encryption_key:attach",
    all: true,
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
  Provider: {
    list: "ListProviders",
    placeholder: "Select providers",
    label: (item) => (item as Types.ProviderRecord).name,
    inputWidth: 160,
    attach: "provider:attach",
    all: true,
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
  /** The options shown but not offered (eg. the ids a policy write
   * may not grant on), by value. A selected one stays removable. */
  optionDisabled?: (value: string) => boolean;
  /** Offer each environment's subtree entry after it (`"<id>/*"`,
   * shown as `<path>/*`): every environment below it, current and
   * future, as a policy's environments take it. */
  subtrees?: boolean;
  /** Labels for the selected values the options do not list (eg. a
   * saved policy's resolved names), by value. */
  names?: Record<string, string>;
  /** The pick references the keys or providers (eg. a Split key's
   * parts): only those the client may attach are options. */
  attaches?: boolean;
  /** Hide these options (eg. the key being edited). A selected one
   * stays. */
  excludeIds?: string[];
}

/** The check a picked option shows, as the dropdown's own. */
const CHECK_STYLE = {
  opacity: 0.4,
  width: "0.8em",
  minWidth: "0.8em",
  height: "0.8em",
};

/** Renders an option. A subtree entry's says what it covers: the
 * environments below, not the one it is anchored at. */
function renderSubtreeOption({
  option,
  checked,
}: ComboboxLikeRenderOptionInput<ComboboxItem>) {
  return (
    <>
      {checked && <CheckIcon style={CHECK_STYLE} />}
      <span>{option.label}</span>
      {subtreeAnchor(option.value) !== undefined && (
        // The space reads in the option's name; the gap lays it out.
        <>
          {" "}
          <Text span fz="xs" c="inherit" opacity={0.6}>
            everything below
          </Text>
        </>
      )}
    </>
  );
}

/**
 * Select multiple resources by id, with options searched server
 * side as the user types (eg. policy grants, the logs filters).
 */
export default function IdMultiSelector({
  type,
  value,
  defaultValue,
  optionDisabled,
  subtrees,
  names,
  attaches,
  excludeIds,
  ...props
}: IdMultiSelectorProps) {
  const resource = RESOURCES[type];
  const attach = attaches ? resource.attach : undefined;
  const access = useMyAccess({ enabled: !!attach });
  const [search, setSearch] = useState("");
  // The request type is only known at runtime (the config table),
  // so the read is untyped and narrowed to Item.
  const searchParams = useSelectorSearch(search);
  const { data } = useRead(
    resource.list as "ListEnvironments",
    resource.all ? { ...searchParams, limit: 0 } : searchParams,
  );
  const items = data as Item[] | undefined;
  // An item's options: its id, then its subtree entry.
  const optionsOf = (item: Item) => {
    const label = resource.label(item);
    const own = { value: item.id, label };
    return subtrees
      ? [own, { value: subtreeEntry(item.id), label: label + SUBTREE_SUFFIX }]
      : [own];
  };

  // Selected values must stay in `data` to keep their name labels
  // while the search narrows the options away from them, so every
  // option ever seen is remembered.
  const [known, setKnown] = useState<Record<string, string>>({});
  useEffect(() => {
    if (items?.length) {
      setKnown((known) => ({
        ...known,
        ...Object.fromEntries(
          items.flatMap(optionsOf).map(({ value, label }) => [value, label]),
        ),
      }));
    }
  }, [items]);
  const selected = value ?? defaultValue ?? [];
  const offered = (item: Item) =>
    !excludeIds?.includes(item.id) &&
    (!attach || allows(access, attach, item.id));
  const options = items
    ?.filter(offered)
    .flatMap(optionsOf)
    .map((option) => ({
      ...option,
      // Mantine offers no remove button on a disabled option's pill.
      disabled:
        !selected.includes(option.value) && !!optionDisabled?.(option.value),
    }));
  const selectedOnly = selected.filter(
    (value) => !options?.some((option) => option.value === value),
  );

  return (
    <MultiSelect
      placeholder={resource.placeholder}
      data={[
        ...(options ?? []),
        ...selectedOnly.map((value) => ({
          value,
          label: known[value] ?? names?.[value] ?? value,
        })),
      ]}
      renderOption={subtrees ? renderSubtreeOption : undefined}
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
