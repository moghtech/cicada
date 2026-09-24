import { useRead, useSelectorSearch } from "@/lib/hooks";
import {
  ActionIcon,
  Badge,
  Button,
  ButtonProps,
  Combobox,
  ComboboxProps,
  Group,
  Stack,
  Text,
} from "@mantine/core";
import { Types } from "cicada_client";
import { ChevronsUpDown } from "lucide-react";
import { ReactNode, useEffect } from "react";
import { ICONS } from "@/lib/icons";
import {
  ColorIntention,
  hexColorByIntention,
  useSearchCombobox,
} from "mogh_ui";

export type ResourceSelectorType =
  | "Checkpoint"
  | "EncryptionKey"
  | "Environment"
  | "FilesystemProvider"
  | "KeyProvider"
  | "SecretProvider";

/** The list item shape the selector renders as an option. */
export type ResourceSelectorItem =
  | Types.CheckpointListItem
  | Types.EncryptionKeyEntity
  | Types.EnvironmentRecord
  | Types.FilesystemProviderRecord
  | Types.KeyProviderRecord
  | Types.SecretProviderRecord;
type Item = ResourceSelectorItem;

interface Resource {
  list: Types.ReadRequest["type"];
  get: Types.ReadRequest["type"];
  /** The per-id read params (environments are addressed by
   * `environment`, everything else by `id`). */
  getParams: (id: string) => object;
  /**
   * Fetch every match rather than the selector page. The list
   * orders by creation, so the options are sorted by name here
   * (the resources are few).
   */
  all?: boolean;
  placeholder: string;
  /** The option text. Defaults to the name. */
  label?: (item: Item) => string;
  /** The option icon color. Defaults to Good. */
  intention?: (item: Item) => ColorIntention;
  /** Extra option decoration (eg. the default and app key badges). */
  badge?: (item: Item) => ReactNode;
}

const RESOURCES: Record<ResourceSelectorType, Resource> = {
  Checkpoint: {
    list: "ListCheckpoints",
    get: "GetCheckpointInfo",
    getParams: (id) => ({ id }),
    placeholder: "Select checkpoint",
    label: (item) => item.name || (item as Types.CheckpointListItem).created_at,
  },
  EncryptionKey: {
    list: "ListEncryptionKeys",
    get: "GetEncryptionKey",
    getParams: (id) => ({ id }),
    all: true,
    placeholder: "Select encryption key",
    intention: (item) =>
      (item as Types.EncryptionKeyEntity).initialized ? "Good" : "Critical",
    badge: (item) => (
      <>
        {(item as Types.EncryptionKeyEntity).default && (
          <Badge size="xs" variant="light">
            Default
          </Badge>
        )}
        {(item as Types.EncryptionKeyEntity).app && (
          <Badge size="xs" variant="light">
            App
          </Badge>
        )}
      </>
    ),
  },
  Environment: {
    list: "ListEnvironments",
    get: "GetEnvironment",
    getParams: (environment) => ({ environment }),
    placeholder: "Select environment",
    label: (item) => (item as Types.EnvironmentRecord).path ?? item.name,
  },
  FilesystemProvider: {
    list: "ListFilesystemProviders",
    get: "GetFilesystemProvider",
    getParams: (id) => ({ id }),
    placeholder: "Select provider",
  },
  KeyProvider: {
    list: "ListKeyProviders",
    get: "GetKeyProvider",
    getParams: (id) => ({ id }),
    all: true,
    placeholder: "Select provider",
  },
  SecretProvider: {
    list: "ListSecretProviders",
    get: "GetSecretProvider",
    getParams: (id) => ({ id }),
    placeholder: "Select provider",
  },
};

interface BaseProps extends ComboboxProps {
  label?: ReactNode;
  description?: ReactNode;
  selected: string | undefined;
  onSelect?: (id: string) => void;
  /**
   * Pick an option while nothing is selected: the first option,
   * or the one flagged default (encryption keys), falling back
   * to the first. Re-runs when `selected` empties (eg. a cleared
   * create-form draft), not only when the options change.
   */
  autoSelect?: "first" | "default";
  disabled?: boolean;
  placeholder?: string;
  targetProps?: ButtonProps;
  /** Show a clear button that selects the empty id. */
  clearable?: boolean;
  /** Hide this option (eg. the resource being compared against). */
  excludeId?: string;
  /** Hide the options this rejects (eg. the subtree an environment
   * cannot move under). */
  filter?: (item: ResourceSelectorItem) => boolean;
  /** The dropdown text when no option matches. */
  emptyText?: ReactNode;
}

/** The props each resource type adds. */
type TypeProps =
  | {
      type: "Checkpoint";
      target: Types.CheckpointTarget;
    }
  | {
      type: "EncryptionKey";
      /** Restrict the options to these key kinds. */
      kinds?: Types.EncryptionKeyKind[];
    }
  | {
      type: "KeyProvider";
      /** Restrict the options to this provider kind (the kind of
       * the provider an External encryption key already lives
       * on, which it can only move within). */
      kind?: Types.KeyProviderKind;
    }
  | { type: "Environment" | "FilesystemProvider" | "SecretProvider" };

export type ResourceSelectorProps = BaseProps & TypeProps;

/** Every type-specific prop, so the union can be destructured. */
type AllProps = BaseProps & {
  type: ResourceSelectorType;
  target?: Types.CheckpointTarget;
  kinds?: Types.EncryptionKeyKind[];
  kind?: Types.KeyProviderKind;
};

/**
 * Select a single resource by id, with options searched server
 * side as the user types. The selection is resolved by id, so
 * the label holds while the search narrows the options away
 * from it.
 */
export default function ResourceSelector(props: ResourceSelectorProps) {
  const {
    type,
    target,
    kinds,
    kind,
    label,
    description,
    selected,
    onSelect,
    autoSelect,
    disabled,
    placeholder,
    position = "bottom-start",
    onOptionSubmit,
    targetProps,
    clearable,
    excludeId,
    filter,
    emptyText = "No results.",
    ...comboboxProps
  } = props as AllProps;
  const resource = RESOURCES[type];
  const Icon = ICONS[type];

  const { search, setSearch, combobox } = useSearchCombobox();
  const searchParams = useSelectorSearch(search);
  const listParams = {
    ...searchParams,
    ...(resource.all ? { limit: 0 } : {}),
    ...(target ? { target } : {}),
  };
  // The request types are only known at runtime (the config
  // table), so these reads are untyped and narrowed to Item.
  const { data, isPending } = useRead(
    resource.list as "ListEnvironments",
    listParams as Types.ListEnvironments,
  );
  const selectedItem = useRead(
    resource.get as "GetEnvironment",
    resource.getParams(selected!) as Types.GetEnvironment,
    { enabled: !!selected },
  ).data as Item | undefined;

  const matches = ((data ?? []) as Item[]).filter(
    (item) =>
      item.id !== excludeId &&
      (!kinds || kinds.includes((item as Types.EncryptionKeyEntity).kind)) &&
      (!kind || (item as Types.KeyProviderRecord).kind === kind) &&
      (!filter || filter(item)),
  );
  const filtered = resource.all
    ? [...matches].sort((a, b) => a.name.localeCompare(b.name))
    : matches;
  // `excludeId` / `filter` hid every option of a full selector page:
  // the matches past the page may still be options, so "No results."
  // would say there are none.
  const fetched = (data ?? []).length;
  const pageHidden =
    filtered.length === 0 &&
    !resource.all &&
    fetched > 0 &&
    fetched >= searchParams.limit;

  const autoId =
    autoSelect &&
    ((autoSelect === "default" &&
      filtered.find((item) => (item as Types.EncryptionKeyEntity).default)
        ?.id) ||
      filtered[0]?.id);
  useEffect(() => {
    autoId && !selected && onSelect?.(autoId);
  }, [autoId, selected]);

  const itemLabel = resource.label ?? ((item: Item) => item.name);
  const itemIntention = resource.intention ?? (() => "Good");
  const intention: ColorIntention = selectedItem
    ? itemIntention(selectedItem)
    : "None";

  const Selector = (
    <Combobox
      store={combobox}
      width="target"
      onOptionSubmit={(id, props) => {
        if (id !== selected) {
          onSelect?.(id);
          onOptionSubmit?.(id, props);
        }
        combobox.closeDropdown();
      }}
      position={position}
      {...comboboxProps}
    >
      <Combobox.Target>
        <Button
          justify="space-between"
          w="100%"
          rightSection={
            <Group gap="xs" ml="sm" wrap="nowrap">
              {clearable && (
                <ActionIcon
                  size="sm"
                  variant="filled"
                  color="red"
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelect?.("");
                  }}
                  disabled={disabled || !selected}
                >
                  <ICONS.Clear size="0.8rem" />
                </ActionIcon>
              )}
              <ChevronsUpDown size="1rem" />
            </Group>
          }
          onClick={() => combobox.toggleDropdown()}
          disabled={disabled}
          loading={isPending}
          {...targetProps}
        >
          <Group gap="0.5rem" wrap="nowrap">
            <Icon size="1rem" color={hexColorByIntention(intention)} />
            <Text className="text-ellipsis">
              {(selectedItem && itemLabel(selectedItem)) ||
                (placeholder ?? resource.placeholder)}
            </Text>
          </Group>
        </Button>
      </Combobox.Target>

      <Combobox.Dropdown>
        <Combobox.Search
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          leftSection={<ICONS.Search size="1rem" style={{ marginRight: 6 }} />}
          placeholder="Search"
        />
        <Combobox.Options mah={224} style={{ overflowY: "auto" }}>
          {filtered.map((item) => (
            <Combobox.Option key={item.id} value={item.id}>
              <Group gap="xs">
                <Icon
                  size="1rem"
                  color={hexColorByIntention(itemIntention(item))}
                />
                <Text>{itemLabel(item)}</Text>
                {resource.badge?.(item)}
              </Group>
            </Combobox.Option>
          ))}
          {filtered.length === 0 && (
            <Combobox.Empty>
              {pageHidden
                ? search
                  ? "No options here: narrow the search to find more."
                  : "No options here: search by name to find more."
                : emptyText}
            </Combobox.Empty>
          )}
        </Combobox.Options>
      </Combobox.Dropdown>
    </Combobox>
  );

  if (label || description) {
    return (
      <Stack gap="0.1rem">
        {label && (
          <Text size="sm" fw="600">
            {label}
          </Text>
        )}
        {description && (
          <Text size="xs" c="dimmed">
            {description}
          </Text>
        )}
        {Selector}
      </Stack>
    );
  } else {
    return Selector;
  }
}
