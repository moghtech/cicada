import { DataTable, SearchInput, Section, SortableHeader } from "mogh_ui";
import { useListParams, useRead } from "@/lib/hooks";
import { keepPreviousData } from "@tanstack/react-query";
import CheckpointLink from "./checkpoint-link";
import { TablePagination } from "./pagination";
import { Types } from "cicada_client";
import { Group } from "@mantine/core";
import { useMemo } from "react";
import { ICONS } from "@/lib/icons";

export interface CheckpointTableProps {
  target: Types.CheckpointTarget | undefined;
}

export default function CheckpointTable({ target }: CheckpointTableProps) {
  const { search, setSearch, page, setPage, params } = useListParams([
    JSON.stringify(target),
  ]);
  const { data } = useRead(
    "ListCheckpoints",
    { target: target!, ...params },
    { enabled: !!target, placeholderData: keepPreviousData },
  );

  // Memoized on the (debounced) query result: search keystrokes
  // re-render the component, but the table only re-renders when
  // its rows change.
  const Table = useMemo(
    () => (
      <DataTable
        tableKey="checkpoints-table-v1"
        mah="max(250px, calc(100vh - 880px))"
        data={data ?? []}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            accessorKey: "name",
            cell: ({ row }) => (
              <CheckpointLink id={row.original.id} checkpoint={row.original} />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Description" />
            ),
            accessorKey: "description",
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Created At" />
            ),
            accessorKey: "created_at",
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Updated At" />
            ),
            accessorKey: "updated_at",
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    ),
    [data],
  );

  return (
    <Section
      title="Checkpoints"
      icon={<ICONS.Checkpoint size="1.2rem" />}
      titleRight={
        <Group ml="4">
          <SearchInput value={search} onSearch={setSearch} />
          <TablePagination page={page} setPage={setPage} count={data?.length} />
        </Group>
      }
    >
      {Table}
    </Section>
  );

  return (
    <>
      <Group>
        <Group></Group>

        <SearchInput value={search} onSearch={setSearch} />

        <TablePagination page={page} setPage={setPage} count={data?.length} />
      </Group>
      {Table}
    </>
  );
}
