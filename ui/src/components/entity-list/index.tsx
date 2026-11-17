import BatchDelete from "@/components/batch-delete";
import { TablePagination } from "@/components/pagination";
import {
  requestErrorMessage,
  useInvalidate,
  useRead,
  useWrite,
} from "@/lib/hooks";
import { useListPage, type ListPageOptions } from "@/lib/list";
import { Group, Text } from "@mantine/core";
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

/** The row of a `List*` read answering an array. */
type RowOf<L extends ReadType> =
  ReadResponses[L] extends Array<infer R> ? R : never;

/** Where the rows of a `List*` answer are. An array is the rows. A
 * read answering an object (ListSecrets: the page beside the
 * mappings it could not read) names them with `rows`, which the type
 * then requires: without it the rows would be `never`, and every use
 * of a row would typecheck against nothing. `rows` hands back a part
 * of the answer, not a new array, so the table's rows stay stable
 * while the answer is. */
type RowsOption<L extends ReadType, Row> = ReadResponses[L] extends unknown[]
  ? { rows?: undefined }
  : { rows: (response: ReadResponses[L]) => Row[] };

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
 * says where the rows went (they can be restored), never "Deleted".
 * With `of`, the delete acted on `count` of the `of.selected` rows
 * sent: Core leaves out the ids the client may not act on (the batch
 * rule) and answers with the rest, so the toast says how many of how
 * many, that the others are out of the client's reach, and why where
 * the page knows a reason the selection cannot show (`of.note`). */
export function batchDeleteMessage(
  noun: EntityNoun,
  count: number,
  archives: boolean,
  of?: { selected: number; note?: string },
): string {
  if (!of || count >= of.selected) {
    return archives
      ? `Moved ${countOf(noun, count)} to the Archive.`
      : `Deleted ${countOf(noun, count)}.`;
  }
  const selected = countOf(noun, of.selected);
  const done = archives
    ? `Moved ${count} of ${selected} to the Archive`
    : `Deleted ${count} of ${selected}`;
  const others =
    of.selected - count === 1
      ? "the other is out of your reach"
      : "the others are out of your reach";
  return `${done}: ${others}${of.note ? ` (${of.note})` : ""}.`;
}

/**
 * The scaffold every paginated `List*` table shares: the page, sort,
 * search and selection ([useListPage]), the read (the previous page
 * shown while the next loads), and the batch delete (its toast,
 * the invalidations and the cleared selection). Spread `table` into
 * the `DataTable`, and render [ListToolbar] above it. A refused
 * listing shows in the table as the request's error, never as "No
 * results".
 *
 * `archives`: the batch delete moves the rows to the Archive (they
 * can be restored there) rather than deleting them, which decides
 * its toast and confirm note.
 *
 * `rows`: where the rows are in an answer that is no array
 * ([RowsOption]); `response` hands the page the whole answer.
 *
 * A batch delete Core applied to some of the selected rows only (it
 * leaves out the ids the client may not act on, and answers with the
 * rest) says so ([batchDeleteMessage], with `leftOutNote` where the
 * page knows why), and the rows left out stay selected.
 */
export function useEntityList<
  L extends ReadType,
  D extends WriteType,
  Row = RowOf<L>,
>({
  list,
  params,
  batchDelete,
  noun,
  archives,
  invalidate = [],
  search = true,
  rows,
  leftOutNote,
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
  /** Why a selected row may be left out by the batch delete although
   * the page offered it, for the toast (eg. the devices a trusted
   * issuer reviews through, which only an admin deletes). */
  leftOutNote?: string;
} & RowsOption<L, Row>): EntityList<Row> & {
  /** The read's answer as Core gave it (the previous page's while
   * the next loads), for what it carries beside the rows. */
  response: ReadResponses[L] | undefined;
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
    data: Row[];
    selectOptions: ReturnType<typeof useListPage>["selectOptions"];
    manualSorting?: boolean;
    onSortingStateChange?: ReturnType<
      typeof useListPage
    >["tableSortProps"]["onSortingStateChange"];
    /** The refusal of a listing which failed, in place of "No
     * results"; absent otherwise (the table's own text). */
    noResults?: ReactNode;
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
  const response = read.data as ReadResponses[L] | undefined;
  const data =
    response === undefined
      ? undefined
      : rows
        ? rows(response)
        : (response as Row[]);
  // A refused listing (a 403 without the list capability, an
  // unreachable Core) is no empty one: the table says why. A failed
  // refetch keeps the rows already listed.
  const plural = noun.plural ?? noun.singular + "s";
  const refusal =
    data === undefined && read.error
      ? requestErrorMessage(
          read.error,
          `Failed to list ${plural.toLowerCase()}.`,
        )
      : undefined;
  const { setSelected } = page;
  const { mutateAsync, isPending: deleting } = useWrite(batchDelete, {
    onSuccess: (deleted, variables) => {
      // The answer lists the rows the delete acted on (an environment's
      // descendants too): a sent id missing from it was left out.
      const done = new Set((deleted as { id: string }[]).map((row) => row.id));
      const sent = (variables as { ids: string[] }).ids;
      const leftOut = sent.filter((id) => !done.has(id));
      notifications.show({
        message: leftOut.length
          ? batchDeleteMessage(noun, sent.length - leftOut.length, archives, {
              selected: sent.length,
              note: leftOutNote,
            })
          : batchDeleteMessage(noun, (deleted as unknown[]).length, archives),
        color: leftOut.length ? "yellow" : "green",
      });
      const reads: ReadType[] = [list, ...invalidate];
      if (archives) reads.push("ListArchive");
      inv(...reads.map((type) => [type] as [ReadType]));
      // The rows left out stay selected, to see which they are.
      setSelected(Object.fromEntries(leftOut.map((id) => [id, true])));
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
      ...(refusal && {
        noResults: (
          <Text c="red" fz="sm">
            {refusal}
          </Text>
        ),
      }),
    }),
    [tableKey, data, tableSortProps, selectOptions, refusal],
  );

  return {
    data,
    response,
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
