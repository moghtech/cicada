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
import { hexColorByIntention, useSearchCombobox } from "mogh_ui";

export interface EncryptionKeySelectorProps extends ComboboxProps {
  label?: ReactNode;
  description?: ReactNode;
  defaultKey?: string;
  selected: string | undefined;
  onSelect?: (id: string) => void;
  autoSelectDefault?: boolean;
  disabled?: boolean;
  placeholder?: string;
  targetProps?: ButtonProps;
  clearable?: boolean;
  /** Restrict the options to these key kinds. */
  kinds?: Types.EncryptionKeyKind[];
}

export default function EncryptionKeySelector({
  label,
  description,
  defaultKey,
  selected,
  onSelect,
  autoSelectDefault = true,
  disabled,
  placeholder,
  position = "bottom-start",
  onOptionSubmit,
  targetProps,
  clearable,
  kinds,
  ...comboboxProps
}: EncryptionKeySelectorProps) {
  const { search, setSearch, combobox } = useSearchCombobox();
  // Options are searched server side. The list orders by creation,
  // so sort the returned page by name for the dropdown.
  const { data: encryptionKeys, isPending } = useRead("ListEncryptionKeys", {
    ...useSelectorSearch(search),
    limit: 0,
  });
  const kindMatches = (encryptionKeys ?? []).filter(
    (key) => !kinds || kinds.includes(key.kind),
  );
  const filtered = [...kindMatches].sort((a, b) =>
    a.name.localeCompare(b.name),
  );

  // Auto-select the top option the dropdown displays (name
  // sorted). Re-runs when `selected` empties (eg. a cleared
  // create-form draft), not only when the options change.
  const defaultEncryptionKey =
    defaultKey ?? filtered.find((ec) => ec.default)?.id ?? filtered[0]?.id;
  useEffect(() => {
    autoSelectDefault &&
      !clearable &&
      defaultEncryptionKey &&
      !selected &&
      onSelect?.(defaultEncryptionKey);
  }, [defaultEncryptionKey, selected]);

  // Resolved by id, so the label holds while the search narrows
  // the options away from the selected key.
  const selectedEncryptionKey = useRead(
    "GetEncryptionKey",
    { id: selected! },
    { enabled: !!selected },
  ).data;
  const name = selectedEncryptionKey?.name;

  const intention = !selectedEncryptionKey
    ? "None"
    : selectedEncryptionKey.initialized
      ? "Good"
      : "Critical";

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
          <Group gap="xs" wrap="nowrap">
            <ICONS.EncryptionKey
              size="1rem"
              color={hexColorByIntention(intention)}
            />
            <Text className="text-ellipsis">
              {name || (placeholder ?? "Select encryption key")}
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
          {filtered.map((encryptionKey) => (
            <Combobox.Option key={encryptionKey.id} value={encryptionKey.id}>
              <Group gap="xs">
                <ICONS.EncryptionKey
                  size="1rem"
                  color={hexColorByIntention(
                    encryptionKey.initialized ? "Good" : "Critical",
                  )}
                />
                <Text>{encryptionKey.name}</Text>
                {encryptionKey.default && (
                  <Badge size="xs" variant="light">
                    Default
                  </Badge>
                )}
              </Group>
            </Combobox.Option>
          ))}
          {filtered.length === 0 && (
            <Combobox.Empty>No results.</Combobox.Empty>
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
