import { useRead, useSelectorSearch } from "@/lib/hooks";
import {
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
import { ReactNode, useEffect, useId } from "react";
import { ICONS } from "@/lib/icons";
import { providerServes } from "@/lib/provider";
import { allows, useMyAccess } from "@/lib/access";
import type { CapabilityName } from "@/lib/capabilities";
import ServesBadges from "@/components/provider-serves";
import {
  ColorIntention,
  hexColorByIntention,
  pickerTargetProps,
  SearchPicker,
  useSearchCombobox,
} from "mogh_ui";

export type ResourceSelectorType =
  | "Checkpoint"
  | "EncryptionKey"
  | "Environment"
  | "Filesystem"
  | "Provider"
  | "User"
  | "Device"
  | "OnboardingKey"
  | "Policy";

/** The list item shape the selector renders as an option. */
export type ResourceSelectorItem =
  | Types.CheckpointListItem
  | Types.EncryptionKeyEntity
  | Types.EnvironmentRecord
  | Types.FilesystemRecord
  | Types.ProviderRecord
  | Types.UserListItem
  | Types.DeviceRecord
  | Types.OnboardingKeyRecord
  | Types.PolicyRecord;
type Item = ResourceSelectorItem;

/** An item's name: a user's is its username. */
const nameOf = (item: Item) => ("username" in item ? item.username : item.name);

/** Users, devices, onboarding keys and policies show whether they
 * are enabled. */
const enabledIntention = (item: Item): ColorIntention =>
  (item as Types.DeviceRecord).enabled ? "Good" : "Critical";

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

/**
 * Picking a key or a provider references it (an environment's or a
 * filesystem's key, a provider's credential key, a rotation target,
 * a mapping's or a source's provider, a key's provider), which takes
 * its `:attach` capability: the options are the ones the client may
 * attach.
 */
const ATTACH: Partial<Record<ResourceSelectorType, CapabilityName>> = {
  EncryptionKey: "encryption_key:attach",
  Provider: "provider:attach",
};

const RESOURCES: Record<ResourceSelectorType, Resource> = {
  Checkpoint: {
    list: "ListCheckpoints",
    get: "GetCheckpointInfo",
    getParams: (id) => ({ id }),
    placeholder: "Select checkpoint",
    label: (item) =>
      (item as Types.CheckpointListItem).name ||
      (item as Types.CheckpointListItem).created_at,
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
    label: (item) => (item as Types.EnvironmentRecord).path ?? nameOf(item),
  },
  Filesystem: {
    list: "ListFilesystems",
    get: "GetFilesystem",
    getParams: (id) => ({ id }),
    placeholder: "Select filesystem",
  },
  Provider: {
    list: "ListProviders",
    get: "GetProvider",
    getParams: (id) => ({ id }),
    all: true,
    placeholder: "Select provider",
    badge: (item) => (
      <ServesBadges
        serves={providerServes(item as Types.ProviderRecord)}
        size="xs"
      />
    ),
  },
  User: {
    list: "ListUsers",
    get: "GetUser",
    getParams: (id) => ({ id }),
    placeholder: "Select user",
    intention: enabledIntention,
    badge: (item) =>
      (item as Types.UserListItem).admin && (
        <Badge size="xs" variant="light">
          Admin
        </Badge>
      ),
  },
  Device: {
    list: "ListDevices",
    get: "GetDevice",
    getParams: (id) => ({ id }),
    placeholder: "Select device",
    intention: enabledIntention,
  },
  OnboardingKey: {
    list: "ListOnboardingKeys",
    get: "GetOnboardingKey",
    getParams: (id) => ({ id }),
    placeholder: "Select onboarding key",
    intention: enabledIntention,
  },
  Policy: {
    list: "ListPolicies",
    get: "GetPolicy",
    getParams: (id) => ({ id }),
    placeholder: "Select policy",
    intention: enabledIntention,
  },
};

interface BaseProps extends ComboboxProps {
  label?: ReactNode;
  description?: ReactNode;
  selected: string | undefined;
  onSelect?: (id: string) => void;
  /**
   * Pick an option while nothing is selected: the first option,
   * or with "default" the encryption key Core takes when none is
   * picked ([defaultOption]). Re-runs when `selected` empties (eg. a
   * cleared create-form draft), not only when the options change.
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
  emptyText?: string;
  /**
   * The pick references the key or provider: only those the client
   * may attach are options (default). Off for a pick that does not
   * attach (eg. a rotation's source, which takes `:rotate` there).
   */
  attaches?: boolean;
}

/**
 * The option Core takes for new data when no key is picked
 * (`default_encryption_key` in bin/core: the active key flagged
 * default, else the most recently created one). Without the flag
 * (the default key archived, or none ever flagged) the first option
 * by name could be a development Database key or a Memory key
 * awaiting initialization, which a form would then send explicitly.
 */
function defaultOption(items: Item[]): Item | undefined {
  const flagged = items.find(
    (item) => (item as Types.EncryptionKeyEntity).default,
  );
  if (flagged) return flagged;
  const createdAt = (item: Item) => {
    const at = Date.parse((item as { created_at?: string }).created_at ?? "");
    return Number.isNaN(at) ? -Infinity : at;
  };
  // The first of the newest: options sorted by name break a tie.
  return items.reduce<Item | undefined>(
    (newest, item) =>
      !newest || createdAt(item) > createdAt(newest) ? item : newest,
    undefined,
  );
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
      type: "Provider";
      /** Restrict the options to this provider kind (the kind of
       * the provider an External encryption key already lives
       * on, which it can only move within). */
      kind?: Types.ProviderKind;
      /** Restrict the options to the providers serving this
       * resource type (the ones an encryption key, a secret mapping
       * or a filesystem may be linked to): the server's `serves`
       * filter. */
      serves?: Types.ProviderResource;
    }
  | {
      type:
        | "Environment"
        | "Filesystem"
        | "User"
        | "Device"
        | "OnboardingKey"
        | "Policy";
    };

export type ResourceSelectorProps = BaseProps & TypeProps;

/** Every type-specific prop, so the union can be destructured. */
type AllProps = BaseProps & {
  type: ResourceSelectorType;
  target?: Types.CheckpointTarget;
  kinds?: Types.EncryptionKeyKind[];
  kind?: Types.ProviderKind;
  serves?: Types.ProviderResource;
};

/**
 * Select a single resource by id, with options searched server
 * side as the user types (mogh_ui's `SearchPicker`). The selection
 * is resolved by id, so the label holds while the search narrows
 * the options away from it.
 */
export default function ResourceSelector(props: ResourceSelectorProps) {
  const {
    type,
    target,
    kinds,
    kind,
    serves,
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
    attaches = true,
    ...comboboxProps
  } = props as AllProps;
  const resource = RESOURCES[type];
  const Icon = ICONS[type];
  const access = useMyAccess();
  const attach = attaches ? ATTACH[type] : undefined;

  const picker = useSearchCombobox();
  const { search, combobox } = picker;
  const searchParams = useSelectorSearch(search);
  const listParams = {
    ...searchParams,
    ...(resource.all ? { limit: 0 } : {}),
    ...(target ? { target } : {}),
    ...(serves ? { serves } : {}),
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
      (!kind || (item as Types.ProviderRecord).kind === kind) &&
      // The server filters by `serves` too: a stale page is still
      // narrowed to what the link may name.
      (!serves ||
        providerServes(item as Types.ProviderRecord).includes(serves)) &&
      (!attach || allows(access, attach, item.id)) &&
      (!filter || filter(item)),
  );
  const filtered = resource.all
    ? [...matches].sort((a, b) => nameOf(a).localeCompare(nameOf(b)))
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
    autoSelect === "default"
      ? defaultOption(filtered)?.id
      : autoSelect && filtered[0]?.id;
  useEffect(() => {
    autoId && !selected && onSelect?.(autoId);
  }, [autoId, selected]);

  // The field's label and description belong to the target button:
  // it is announced as "<label> <value>", not by its value alone.
  const id = useId();
  const labelId = label ? `${id}-label` : undefined;
  const valueId = `${id}-value`;
  const descriptionId = description ? `${id}-description` : undefined;

  const itemLabel = resource.label ?? nameOf;
  const itemIntention = resource.intention ?? (() => "Good");
  const intention: ColorIntention = selectedItem
    ? itemIntention(selectedItem)
    : "None";

  const Selector = (
    <SearchPicker
      picker={picker}
      width="target"
      position={position}
      onOptionSubmit={(id, props) => {
        if (id !== selected) {
          onSelect?.(id);
          onOptionSubmit?.(id, props);
        }
        combobox.closeDropdown();
      }}
      target={
        <Button
          {...pickerTargetProps(combobox)}
          w="100%"
          // Beside the clear button (a row), a long value ellipsizes
          // rather than pushing it out.
          miw={0}
          disabled={disabled}
          loading={isPending}
          aria-labelledby={labelId && `${labelId} ${valueId}`}
          aria-describedby={descriptionId}
          {...targetProps}
        >
          <Group gap="0.5rem" wrap="nowrap">
            <Icon size="1rem" color={hexColorByIntention(intention)} />
            <Text id={valueId} className="text-ellipsis">
              {(selectedItem && itemLabel(selectedItem)) ||
                (placeholder ?? resource.placeholder)}
            </Text>
          </Group>
        </Button>
      }
      empty={filtered.length === 0}
      emptyText={
        pageHidden
          ? search
            ? "No options here: narrow the search to find more."
            : "No options here: search by name to find more."
          : emptyText
      }
      // A button of its own beside the target (not nested in it):
      // selects the empty id.
      onClear={clearable ? () => onSelect?.("") : undefined}
      canClear={!disabled && !!selected}
      clearLabel="Clear selection"
      {...comboboxProps}
    >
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
    </SearchPicker>
  );

  if (label || description) {
    return (
      <Stack gap="0.1rem">
        {label && (
          <Text id={labelId} size="sm" fw="600">
            {label}
          </Text>
        )}
        {description && (
          <Text id={descriptionId} size="xs" c="dimmed">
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
