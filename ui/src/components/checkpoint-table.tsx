import {
  DataTable,
  SearchInput,
  Section,
  SectionProps,
  SortableHeader,
} from "mogh_ui";
import { useListParams, useRead } from "@/lib/hooks";
import { keepPreviousData } from "@tanstack/react-query";
import CheckpointLink from "./checkpoint-link";
import { TablePagination } from "./pagination";
import { Types } from "cicada_client";
import { Group } from "@mantine/core";
import { useMemo } from "react";
import { ICONS } from "@/lib/icons";

export interface CheckpointTableProps extends SectionProps {
  target: Types.CheckpointTarget | undefined;
}

export default function CheckpointTable({
  target,
  ...props
}: CheckpointTableProps) {
  const { search, setSearch, page, setPage, params, tableSortProps } =
    useListParams({
      sortKeys: Object.values(Types.CheckpointSortBy),
      deps: [JSON.stringify(target)],
    });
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
        tableKey="checkpoints-table-v2"
        mah="max(250px, calc(100vh - 880px))"
        data={data ?? []}
        {...tableSortProps}
        columns={[
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Name" />
            ),
            id: Types.CheckpointSortBy.Name,
            accessorKey: "name",
            cell: ({ row }) => (
              <CheckpointLink id={row.original.id} checkpoint={row.original} />
            ),
          },
          {
            header: ({ column }) => (
              <SortableHeader column={column} title="Description" />
            ),
            id: Types.CheckpointSortBy.Description,
            accessorKey: "description",
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Created At"
                sortDescFirst
              />
            ),
            id: Types.CheckpointSortBy.CreatedAt,
            accessorKey: "created_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.created_at).toLocaleString(),
          },
          {
            header: ({ column }) => (
              <SortableHeader
                column={column}
                title="Updated At"
                sortDescFirst
              />
            ),
            id: Types.CheckpointSortBy.UpdatedAt,
            accessorKey: "updated_at",
            sortDescFirst: true,
            cell: ({ row }) =>
              new Date(row.original.updated_at).toLocaleString(),
          },
        ]}
      />
    ),
    [data, tableSortProps],
  );

  if (!search && !page && !data?.length) return null;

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
      {...props}
    >
      {Table}
    </Section>
  );
}
