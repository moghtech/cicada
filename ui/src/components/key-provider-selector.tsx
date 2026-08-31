import { useRead, useSelectorSearch } from "@/lib/hooks";
import {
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

export interface KeyProviderSelectorProps extends ComboboxProps {
  label?: ReactNode;
  selected: string | undefined;
  onSelect?: (id: string) => void;
  autoSelectFirst?: boolean;
  disabled?: boolean;
  placeholder?: string;
  targetProps?: ButtonProps;
  /** Restrict the options to this provider kind (the kind a
   * remote encryption key is created on). */
  kind?: Types.KeyProviderKind;
}

export default function KeyProviderSelector({
  label,
  selected,
  onSelect,
  autoSelectFirst,
  disabled,
  placeholder,
  position = "bottom-start",
  onOptionSubmit,
  targetProps,
  kind,
  ...comboboxProps
}: KeyProviderSelectorProps) {
  const { search, setSearch, combobox } = useSearchCombobox();
  // Options come searched from the server; the kind filter is
  // applied here (providers are few).
  const { data, isPending } = useRead("ListKeyProviders", {
    ...useSelectorSearch(search),
    limit: 0,
  });
  const filtered = (data ?? [])
    .filter((provider) => !kind || provider.kind === kind)
    .sort((a, b) => a.name.localeCompare(b.name));

  const firstProvider = filtered[0]?.id;
  useEffect(() => {
    autoSelectFirst && firstProvider && !selected && onSelect?.(firstProvider);
  }, [firstProvider, selected]);

  // Resolved by id, so the label holds while the search narrows
  // the options away from the selected provider.
  const selectedProvider = useRead(
    "GetKeyProvider",
    { id: selected! },
    { enabled: !!selected },
  ).data;
  const name = selectedProvider?.name;

  const intention = !selectedProvider ? "None" : "Good";

  const Selector = (
    <Combobox
      store={combobox}
      width="target"
      onOptionSubmit={(id, props) => {
        onSelect?.(id);
        onOptionSubmit?.(id, props);
        combobox.closeDropdown();
      }}
      position={position}
      {...comboboxProps}
    >
      <Combobox.Target>
        <Button
          justify="space-between"
          w="100%"
          rightSection={<ChevronsUpDown size="1rem" />}
          onClick={() => combobox.toggleDropdown()}
          disabled={disabled}
          loading={isPending}
          {...targetProps}
        >
          <Group gap="xs" wrap="nowrap">
            <ICONS.KeyProvider
              size="1rem"
              color={hexColorByIntention(intention)}
            />
            <Text className="text-ellipsis">
              {name || (placeholder ?? "Select provider")}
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
          {filtered.map((provider) => (
            <Combobox.Option key={provider.id} value={provider.id}>
              <Group gap="xs">
                <ICONS.KeyProvider
                  size="1rem"
                  color={hexColorByIntention("Good")}
                />
                <Text>{provider.name}</Text>
              </Group>
            </Combobox.Option>
          ))}
          {filtered.length === 0 && (
            <Combobox.Empty>
              {kind ? `No ${kind} providers.` : "No results."}
            </Combobox.Empty>
          )}
        </Combobox.Options>
      </Combobox.Dropdown>
    </Combobox>
  );

  if (label) {
    return (
      <Stack gap="0.1rem">
        <Text size="sm" fw="600">
          {label}
        </Text>
        {Selector}
      </Stack>
    );
  } else {
    return Selector;
  }
}
