import { TablePagination } from "@/components/pagination";
import BatchDelete from "@/components/batch-delete";
import ExpiresIn from "@/components/expires-in";
import { CidrWhitelistCell } from "@/components/cidr-whitelist-input";
import { credentialNameError } from "@/create/credential-fields";
import { type ListColumn, type ListPage, timestampColumns } from "@/lib/list";
import { ICONS } from "@/lib/icons";
import {
  ActionIcon,
  Button,
  Group,
  Popover,
  Stack,
  TextInput,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { Pencil } from "lucide-react";
import { DataTable, EnableSwitch, SearchInput, SortableHeader } from "mogh_ui";
import { type ReactNode, useMemo, useState } from "react";

/** What the profile's api key and signing key tables list. */
export interface CredentialKey {
  id: string;
  name: string;
  enabled: boolean;
  expires_at?: string;
  cidr_whitelist?: string[];
  created_at: string;
  updated_at: string;
}

/** The sort keys both tables share (`Types.ApiKeySortBy` /
 * `Types.SigningKeySortBy`). */
interface CredentialKeySortBy {
  Name: string;
  Enabled: string;
  ExpiresAt: string;
  CreatedAt: string;
  UpdatedAt: string;
}

/** The update both tables make inline: the name, the enabled switch
 * and the source ips. */
export type CredentialKeyUpdate = {
  id: string;
  name?: string;
  enabled?: boolean;
  cidr_whitelist?: string[];
};

/**
 * The profile's list of the user's api keys or signing keys: the
 * name (renamed inline), the kind's own key column (`keyColumn`), the
 * enabled switch, the expiry, the source ips and the timestamps, with
 * create (`create`), batch delete, search and pages.
 */
export function CredentialKeyTable<T extends CredentialKey>({
  entity,
  tableKey,
  noBorder,
  list,
  data,
  sortBy,
  keyColumn,
  update,
  onDelete,
  create,
}: {
  /** The singular entity type, eg. "Api Key". */
  entity: string;
  tableKey: string;
  noBorder?: boolean;
  /** The table's `useListPage`. */
  list: ListPage<string>;
  data: T[] | undefined;
  sortBy: CredentialKeySortBy;
  keyColumn: ListColumn<T>;
  /** Rejects when the update fails (the write's notification says
   * why). */
  update: (update: CredentialKeyUpdate) => Promise<unknown>;
  onDelete: (ids: string[]) => Promise<unknown>;
  create: ReactNode;
}) {
  const { tableSortProps, selectOptions } = list;
  // Memoized on the (debounced) query result: search keystrokes
  // re-render the page, but the table only re-renders when its
  // rows or selection change.
  const Table = useMemo(
    () => (
      <DataTable
        noBorder={noBorder}
        tableKey={tableKey}
        data={data ?? []}
        {...tableSortProps}
        selectOptions={selectOptions}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: sortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <NameCell
                name={row.original.name}
                onRename={(name) => update({ id: row.original.id, name })}
              />
            ),
          },
          keyColumn,
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Enabled" sortDescFirst />
            ),
            id: sortBy.Enabled,
            accessorKey: "enabled",
            sortDescFirst: true,
            cell: ({ row }) => (
              <EnableSwitch
                checked={row.original.enabled}
                onCheckedChange={(enabled) =>
                  update({ id: row.original.id, enabled }).catch(() => {})
                }
                redDisabled={false}
              />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Expires In" />
            ),
            id: sortBy.ExpiresAt,
            accessorKey: "expires_at",
            cell: ({ row }) => (
              <ExpiresIn expires_at={row.original.expires_at} />
            ),
          },
          {
            header: "Source IPs",
            id: "cidr_whitelist",
            accessorKey: "cidr_whitelist",
            enableSorting: false,
            cell: ({ row }) => (
              <CidrWhitelistCell
                value={row.original.cidr_whitelist ?? []}
                onSave={(cidr_whitelist) =>
                  update({ id: row.original.id, cidr_whitelist }).catch(
                    () => {},
                  )
                }
              />
            ),
          },
          ...timestampColumns<T>(sortBy),
        ]}
      />
    ),
    [
      data,
      keyColumn,
      noBorder,
      selectOptions,
      sortBy,
      tableKey,
      tableSortProps,
      update,
    ],
  );

  return (
    <Stack>
      <Group>
        {create}
        <BatchDelete
          entity={entity}
          items={data}
          selectedIds={list.selectedIds}
          onDelete={onDelete}
        />

        <SearchInput value={list.search} onSearch={list.setSearch} />

        <TablePagination
          page={list.page}
          setPage={list.setPage}
          count={data?.length}
        />
      </Group>
      {Table}
    </Stack>
  );
}

/** A key's name in its table cell, renamed in an inline popover.
 * The rename follows the create form's name rule; a failed one keeps
 * the popover open to fix the name. */
function NameCell({
  name,
  onRename,
}: {
  name: string;
  onRename: (name: string) => Promise<unknown>;
}) {
  const [opened, { open, close }] = useDisclosure(false);
  const [draft, setDraft] = useState(name);
  const [pending, setPending] = useState(false);
  const error = credentialNameError(draft);
  const submit = async () => {
    if (error || pending) return;
    if (draft === name) return close();
    setPending(true);
    try {
      await onRename(draft);
      close();
    } catch {
      // Notified by the write. Keep the input open to fix the name.
    } finally {
      setPending(false);
    }
  };
  return (
    <Popover
      opened={opened}
      onChange={(opened) => (opened ? open() : close())}
      position="bottom-start"
      width={360}
      trapFocus
    >
      <Popover.Target>
        <Button
          variant="subtle"
          size="compact-sm"
          color="gray"
          c="var(--mantine-color-text)"
          rightSection={<Pencil size="0.8rem" />}
          onClick={() => {
            setDraft(name);
            open();
          }}
        >
          {name}
        </Button>
      </Popover.Target>
      <Popover.Dropdown onClick={(e) => e.stopPropagation()}>
        <Group gap="xs" wrap="nowrap" align="flex-start">
          <TextInput
            aria-label="Name"
            placeholder="Enter name"
            value={draft}
            onChange={(e) => setDraft(e.currentTarget.value)}
            onKeyDown={(e) => e.key === "Enter" && submit()}
            error={error}
            disabled={pending}
            autoFocus
            flex={1}
          />
          <ActionIcon
            title="Save name"
            variant="filled"
            size="lg"
            onClick={submit}
            loading={pending}
            disabled={!!error}
          >
            <ICONS.Save size="1rem" />
          </ActionIcon>
        </Group>
      </Popover.Dropdown>
    </Popover>
  );
}
