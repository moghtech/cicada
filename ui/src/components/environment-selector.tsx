import { cicada_client, useRead, useSelectorSearch } from "@/lib/hooks";
import {
  ActionIcon,
  Button,
  ButtonProps,
  Combobox,
  ComboboxProps,
  Group,
  MultiSelect,
  MultiSelectProps,
  Stack,
  TagsInput,
  TagsInputProps,
  Text,
} from "@mantine/core";
import { useQueries } from "@tanstack/react-query";
import { ChevronsUpDown } from "lucide-react";
import { ReactNode, useState } from "react";
import { ICONS } from "@/lib/icons";
import { hexColorByIntention, useSearchCombobox } from "mogh_ui";

export interface EnvironmentSelectorProps extends ComboboxProps {
  label?: ReactNode;
  description?: ReactNode;
  selected: string | undefined;
  onSelect?: (id: string) => void;
  disabled?: boolean;
  placeholder?: string;
  targetProps?: ButtonProps;
  clearable?: boolean;
}

/// Select a single secret environment (by id).
/// Options are searched server side as the user types.
/// No auto-select: an empty selection is meaningful (the secret
/// create form creates a new environment when none is picked).
export default function EnvironmentSelector({
  label,
  description,
  selected,
  onSelect,
  disabled,
  placeholder,
  position = "bottom-start",
  onOptionSubmit,
  targetProps,
  clearable,
  ...comboboxProps
}: EnvironmentSelectorProps) {
  const { search, setSearch, combobox } = useSearchCombobox();
  // Options come name-ordered and searched from the server.
  const { data: filtered, isPending } = useRead(
    "ListEnvironments",
    useSelectorSearch(search),
  );

  // Resolved by id, so the label holds while the search narrows
  // the options away from the selected environment.
  const selectedEnvironment = useRead(
    "GetEnvironment",
    { environment: selected! },
    { enabled: !!selected },
  ).data;
  const name = selectedEnvironment?.name;

  const intention = selectedEnvironment ? "Good" : "None";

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
            <ICONS.Environment
              size="1rem"
              color={hexColorByIntention(intention)}
            />
            <Text className="text-ellipsis">
              {name || (placeholder ?? "Select environment")}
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
          {filtered?.map((environment) => (
            <Combobox.Option key={environment.id} value={environment.id}>
              <Group gap="xs">
                <ICONS.Environment
                  size="1rem"
                  color={hexColorByIntention("Good")}
                />
                <Text>{environment.name}</Text>
              </Group>
            </Combobox.Option>
          ))}
          {filtered?.length === 0 && (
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
      maw={400}
      styles={{
        pillsList: {
          flexWrap: "nowrap",
          overflowX: "auto",
          scrollbarWidth: "none",
        },
        pill: { flexShrink: 0 },
        inputField: { maxWidth: 120 },
      }}
      searchValue={search}
      onSearchChange={(search) => setSearch(search)}
      clearable
      {...props}
    />
  );
}
