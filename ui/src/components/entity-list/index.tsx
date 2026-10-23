import BatchDelete from "@/components/batch-delete";
import { TablePagination } from "@/components/pagination";
import { useInvalidate, useRead, useWrite } from "@/lib/hooks";
import { useListPage, type ListPageOptions } from "@/lib/list";
import { Group } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { keepPreviousData } from "@tanstack/react-query";
import { Types, type ReadResponses } from "cicada_client";
import { SearchInput } from "mogh_ui";
import { useMemo, type ReactNode } from "react";

type ReadType = Types.ReadRequest["type"];
type ReadParams<T extends ReadType> = Extract<
  Types.ReadRequest,
  { type: T }
>["params"];
type WriteType = Types.WriteRequest["type"];

/** The params a list page sets itself: the rest of a request are the
 * caller's (eg. a parent or provider filter). */
type PageParams = "limit" | "page" | "sort_by" | "sort_desc" | "terms";

/** The row of a `List*` read. */
type RowOf<L extends ReadType> =
  ReadResponses[L] extends Array<infer R> ? R : never;

/** How a list page names its rows, eg. "Secret Provider" and (the
 * default, `singular` + "s") "Secret Providers". */
export type EntityNoun = { singular: string; plural?: string };

/** What [useEntityList] gives a page, and [ListToolbar] reads. */
export interface EntityList<Row> {
  /** The listed rows (the previous page's while the next loads). */
  data: Row[] | undefined;
  isPending: boolean;
  page: number;
  setPage: (page: number) => void;
  /** The search input's state, for a table with a search. */
  search?: { value: string; set: (search: string) => void };
  /** The selected row ids. */
  selectedIds: string[];
  noun: EntityNoun;
  archives: boolean;
  /** Deletes (or archives) the rows. */
  deleteRows: (ids: string[]) => Promise<unknown>;
  deleting: boolean;
}

/** `noun` for `count` rows, lower case: "1 secret", "3 secrets". */
export function countOf(noun: EntityNoun, count: number): string {
  const plural = noun.plural ?? noun.singular + "s";
  return `${count} ${(count === 1 ? noun.singular : plural).toLowerCase()}`;
}

/** The toast after a list page's batch delete: an archiving delete
 * says where the rows went (they can be restored), never "Deleted". */
export function batchDeleteMessage(
  noun: EntityNoun,
  count: number,
  archives: boolean,
): string {
  return archives
    ? `Moved ${countOf(noun, count)} to the Archive.`
    : `Deleted ${countOf(noun, count)}.`;
}

/**
 * The scaffold every paginated `List*` table shares: the page, sort,
 * search and selection ([useListPage]), the read (the previous page
 * shown while the next loads), and the batch delete (its toast,
 * the invalidations and the cleared selection). Spread `table` into
 * the `DataTable`, and render [ListToolbar] above it.
 *
 * `archives`: the batch delete moves the rows to the Archive (they
 * can be restored there) rather than deleting them, which decides
 * its toast and confirm note.
 */
export function useEntityList<L extends ReadType, D extends WriteType>({
  list,
  params,
  batchDelete,
  noun,
  archives,
  invalidate = [],
  search = true,
  ...options
}: ListPageOptions<string> & {
  /** The `List*` read. */
  list: L;
  /** The read's params beyond the page, sort and search. */
  params?: Omit<ReadParams<L>, PageParams>;
  /** The `BatchDelete*` write (params `{ ids }`). */
  batchDelete: D;
  noun: EntityNoun;
  archives: boolean;
  /** The reads a delete changes besides this list (and the Archive,
   * for an archiving delete). */
  invalidate?: ReadType[];
  /** A search input feeding the request's `terms`. */
  search?: boolean;
}): EntityList<RowOf<L>> & {
  /** The page's request params: page, sort and search terms. */
  params: {
    limit: number;
    page: number;
    sort_by?: string;
    sort_desc?: boolean;
    terms?: string[];
  };
  /** Spread into the `DataTable`. */
  table: {
    tableKey: string;
    data: RowOf<L>[];
    selectOptions: ReturnType<typeof useListPage>["selectOptions"];
    manualSorting?: boolean;
    onSortingStateChange?: ReturnType<
      typeof useListPage
    >["tableSortProps"]["onSortingStateChange"];
  };
} {
  const inv = useInvalidate();
  const page = useListPage({ ...options, search: true });
  const { search: searchValue, setSearch } = page;
  // The tables without a search send no terms.
  const pageParams = search
    ? page.params
    : (({ terms: _, ...rest }) => rest)(page.params);
  const requestParams = { ...params, ...pageParams };
  // Typed per request at the call sites: generic over the read
  // here, which `useRead` can't relate to its params.
  const read = useRead(list, requestParams as never, {
    placeholderData: keepPreviousData,
  });
  const data = read.data as RowOf<L>[] | undefined;
  const { setSelected } = page;
  const { mutateAsync, isPending: deleting } = useWrite(batchDelete, {
    onSuccess: (deleted) => {
      notifications.show({
        message: batchDeleteMessage(
          noun,
          (deleted as unknown[]).length,
          archives,
        ),
        color: "green",
      });
      const reads: ReadType[] = [list, ...invalidate];
      if (archives) reads.push("ListArchive");
      inv(...reads.map((type) => [type] as [ReadType]));
      setSelected({});
    },
  });
  // Every `BatchDelete*` takes `{ ids }`.
  const deleteRows = (ids: string[]) => mutateAsync({ ids } as never);

  const { tableSortProps, selectOptions } = page;
  const tableKey = options.tableKey;
  // Stable while the rows, sort and selection are: a memoized table
  // can list it in its deps (search keystrokes re-render the page,
  // not the table).
  const table = useMemo(
    () => ({
      tableKey,
      data: data ?? [],
      ...tableSortProps,
      selectOptions,
    }),
    [tableKey, data, tableSortProps, selectOptions],
  );

  return {
    data,
    isPending: read.isPending,
    params: pageParams,
    page: page.page,
    setPage: page.setPage,
    search: search ? { value: searchValue, set: setSearch } : undefined,
    selectedIds: page.selectedIds,
    table,
    noun,
    archives,
    deleteRows,
    deleting,
  };
}

/**
 * The toolbar above a list page's table: the create button, the batch
 * delete of the selected rows (with `canDelete`), anything the page
 * adds (`children`), the search and the pagination.
 */
export function ListToolbar<Row extends { id: string }>({
  list,
  create,
  canDelete = true,
  deleteLabel,
  deleteNote,
  children,
}: {
  list: EntityList<Row>;
  create?: ReactNode;
  canDelete?: boolean;
  /** The confirm's line for a selected row. Default: its name. */
  deleteLabel?: (row: Row) => ReactNode;
  /** What the delete does beyond the default note: an archiving
   * delete's consequences while archived, or a permanent delete's. */
  deleteNote?: string;
  children?: ReactNode;
}) {
  const { noun } = list;
  const plural = noun.plural ?? noun.singular + "s";
  const note = list.archives
    ? `The ${plural.toLowerCase()} move to the Archive, where they can be restored or permanently deleted.` +
      (deleteNote ? ` ${deleteNote}` : "")
    : (deleteNote ?? "This cannot be undone.");
  return (
    <Group>
      {create}
      {canDelete && (
        <BatchDelete
          entity={noun.singular}
          plural={plural}
          items={list.data}
          selectedIds={list.selectedIds}
          label={deleteLabel}
          note={note}
          onDelete={list.deleteRows}
          loading={list.deleting}
        />
      )}
      {children}
      {list.search && (
        <SearchInput value={list.search.value} onSearch={list.search.set} />
      )}
      <TablePagination
        page={list.page}
        setPage={list.setPage}
        count={list.data?.length}
      />
    </Group>
  );
}
