import type { DataTableFeatures } from "mogh_ui";
import { SortableHeader } from "mogh_ui";
import { useDebouncedValue } from "@mantine/hooks";
import { cappedSearchInput, searchTerms } from "./search";
import type {
  ColumnDef,
  RowData,
  RowSelectionState,
  SortingState,
} from "@tanstack/react-table";
import {
  type Dispatch,
  type SetStateAction,
  useCallback,
  useMemo,
  useRef,
  useState,
} from "react";

/** Matches the server's default `List*` page size. */
export const PAGE_SIZE = 30;

/** The server-side sort of a `List*` request: no sorted column
 * means the server default order, so the table's asc -> desc ->
 * unsorted cycle round-trips cleanly. */
type ListSort<S extends string> = { sort_by?: S; sort_desc?: boolean };

/** The request sort for a tanstack sorting state: the first sorted
 * column with a server sort key (a client-only column never
 * reaches the server). */
function sortOf<S extends string>(
  sorting: SortingState,
  sortKeys: S[] | undefined,
): ListSort<S> {
  const s = sorting.find((s) => sortKeys?.includes(s.id as S));
  return s ? { sort_by: s.id as S, sort_desc: s.desc } : {};
}

/** The sort `DataTable` persisted under `data-table-<tableKey>` (a
 * tanstack `SortingState`), so the first request already carries
 * it. The table only reports the persisted sort from a layout
 * effect, after the query subscribed: seeding from the same entry
 * saves the unsorted round trip that would otherwise go out first. */
function storedSort<S extends string>(
  tableKey: string,
  sortKeys: S[] | undefined,
): ListSort<S> {
  if (!sortKeys) return {};
  try {
    const stored = localStorage.getItem("data-table-" + tableKey);
    const sorting = stored ? JSON.parse(stored) : [];
    return Array.isArray(sorting) ? sortOf(sorting, sortKeys) : {};
  } catch {
    return {};
  }
}

export interface ListPageOptions<S extends string> {
  /** The `DataTable`'s `tableKey`: its persisted sort seeds the
   * request sort. */
  tableKey: string;
  /** The request's sortable column ids (`Object.values(Types.XSortBy)`,
   * which the table's sortable column ids match). */
  sortKeys?: S[];
  /** Filters feeding the same query; when one changes (by value),
   * the page and selection reset. */
  deps?: unknown[];
}

type SelectionState = [
  RowSelectionState,
  Dispatch<SetStateAction<RowSelectionState>>,
];

export interface PagedList<S extends string> {
  page: number;
  setPage: (page: number) => void;
  /** Spread into the `List*` request. */
  params: { limit: number; page: number } & ListSort<S>;
  /** Spread into the `DataTable`. Stable identity, so a memoized
   * table can list it in its deps. */
  tableSortProps: {
    manualSorting?: boolean;
    onSortingStateChange?: (sorting: SortingState) => void;
  };
  selected: RowSelectionState;
  setSelected: SelectionState[1];
  /** The selected row ids (rows of the current listing only). */
  selectedIds: string[];
  /** The `DataTable`'s `selectOptions` for rows keyed by `id`;
   * extend it (eg. `canSelectRow`) by spreading. */
  selectOptions: {
    selectKey: (row: { id: string }) => string;
    state: SelectionState;
  };
}

/** A search value and its setter, as `useState` returns them. */
export type SearchState = [string, (search: string) => void];

export interface ListPage<S extends string> extends PagedList<S> {
  search: string;
  /** Sets the search, held to Core's bounds (`cappedSearchInput`):
   * typing past them stops. */
  setSearch: (search: string) => void;
  /** Spread into the `List*` request: `terms` are the debounced
   * search split on spaces (the server matches names containing
   * every term), within Core's bounds (`searchTerms`: at most 10
   * terms of 256 characters, a 400 past them). */
  params: PagedList<S>["params"] & { terms: string[] };
}

/**
 * Page, server-side sort and row selection of a paginated `List*`
 * table. The page resets to the first when a filter (`deps`) or
 * the sort changes, in the same render, so no request goes out for
 * a stale page. The selection is per listing: ids from another
 * page, search or ordering would be invisible in the table (and
 * unnamed in the delete confirm), so it clears whenever the listing
 * changes.
 */
function usePagedList<S extends string>({
  tableKey,
  sortKeys,
  deps = [],
}: ListPageOptions<S>): PagedList<S> {
  const [page, setPage] = useState(0);
  const [sort, setSort] = useState<ListSort<S>>(() =>
    storedSort(tableKey, sortKeys),
  );
  const [selected, setSelected] = useState<RowSelectionState>({});

  // Derived during render (not in an effect, which would let a
  // request for the old page of the new filter out first).
  const depsKey = JSON.stringify(deps);
  const [prevDepsKey, setPrevDepsKey] = useState(depsKey);
  if (prevDepsKey !== depsKey) {
    setPrevDepsKey(depsKey);
    setPage(0);
  }
  const listingKey = JSON.stringify([depsKey, page, sort]);
  const [prevListingKey, setPrevListingKey] = useState(listingKey);
  if (prevListingKey !== listingKey) {
    setPrevListingKey(listingKey);
    setSelected({});
  }

  // The table reports its sorting state on mount too (the persisted
  // one, already seeded above): only an actual change resets the
  // page. Read through refs so the callback can stay stable.
  const sortRef = useRef(sort);
  const sortKeysRef = useRef(sortKeys);
  sortKeysRef.current = sortKeys;
  const onSortingStateChange = useCallback((sorting: SortingState) => {
    const next = sortOf(sorting, sortKeysRef.current);
    const prev = sortRef.current;
    if (prev.sort_by === next.sort_by && prev.sort_desc === next.sort_desc) {
      return;
    }
    sortRef.current = next;
    setSort(next);
    setPage(0);
  }, []);
  const manualSorting = !!sortKeys;
  const tableSortProps = useMemo(
    () => (manualSorting ? { manualSorting: true, onSortingStateChange } : {}),
    [manualSorting, onSortingStateChange],
  );

  const selectedIds = useMemo(() => Object.keys(selected), [selected]);
  const selectOptions = useMemo(
    () => ({
      selectKey: (row: { id: string }) => row.id,
      state: [selected, setSelected] as SelectionState,
    }),
    [selected],
  );

  return {
    page,
    setPage,
    params: { limit: PAGE_SIZE, page, ...sort },
    tableSortProps,
    selected,
    setSelected,
    selectedIds,
    selectOptions,
  };
}

/**
 * [usePagedList] plus server-side search, the standard shape of a
 * `List*` page. `search: false` for the tables without a search
 * input (their requests carry no `terms`). `searchState` hands the
 * hook a search the page owns instead of its own state: the logs
 * page keeps it in the url query, so a searched view can be
 * linked. The debounce applies either way.
 */
export function useListPage<S extends string>(
  options: ListPageOptions<S> & { search: false },
): PagedList<S>;
export function useListPage<S extends string>(
  options: ListPageOptions<S> & {
    search?: true;
    searchState?: SearchState;
  },
): ListPage<S>;
export function useListPage<S extends string>({
  search: withSearch = true,
  searchState,
  deps = [],
  ...options
}: ListPageOptions<S> & {
  search?: boolean;
  searchState?: SearchState;
}): PagedList<S> | ListPage<S> {
  const ownSearch = useState("");
  const [search, setSearchValue] = searchState ?? ownSearch;
  const setSearch = useCallback(
    (search: string) => setSearchValue(cappedSearchInput(search)),
    [setSearchValue],
  );
  const [debounced] = useDebouncedValue(search, 200);
  // Capped here too: a search the page owns (a linked url) wasn't
  // typed through `setSearch`.
  const terms = useMemo(() => searchTerms(debounced), [debounced]);
  const list = usePagedList({
    ...options,
    deps: withSearch ? [debounced, ...deps] : deps,
  });
  if (!withSearch) return list;
  return { ...list, search, setSearch, params: { terms, ...list.params } };
}

// ============== COLUMNS ==============

/** A column of a `List*` table over rows of `T`. */
export type ListColumn<T extends RowData> = ColumnDef<
  DataTableFeatures,
  T,
  unknown
>;

/** The `Created At` column of a `List*` table, sorted through the
 * request's `CreatedAt` sort key. The row type is passed
 * explicitly: inferred, it would fall back to the constraint and
 * the table would infer its row type from the spread column rather
 * than its data. */
export function createdAtColumn<T extends RowData & { created_at: string }>(
  sortKey: string,
  { sortDescFirst = true }: { sortDescFirst?: boolean } = {},
): ListColumn<T> {
  return {
    header: ({ column }) => (
      <SortableHeader
        column={column}
        title="Created At"
        sortDescFirst={sortDescFirst}
      />
    ),
    id: sortKey,
    accessorKey: "created_at",
    sortDescFirst,
    cell: ({ row }) => new Date(row.original.created_at).toLocaleString(),
  };
}

/** The `Updated At` column of a `List*` table (newest first),
 * sorted through the request's `UpdatedAt` sort key. */
export function updatedAtColumn<T extends RowData & { updated_at: string }>(
  sortKey: string,
): ListColumn<T> {
  return {
    header: ({ column }) => (
      <SortableHeader column={column} title="Updated At" sortDescFirst />
    ),
    id: sortKey,
    accessorKey: "updated_at",
    sortDescFirst: true,
    cell: ({ row }) => new Date(row.original.updated_at).toLocaleString(),
  };
}

/** The trailing `Created At` / `Updated At` columns of a `List*`
 * table, sorted through the request's sort keys. */
export function timestampColumns<
  T extends RowData & { created_at: string; updated_at: string },
>(
  sortBy: { CreatedAt: string; UpdatedAt: string },
  options?: { createdDescFirst?: boolean },
): ListColumn<T>[] {
  return [
    createdAtColumn<T>(sortBy.CreatedAt, {
      sortDescFirst: options?.createdDescFirst,
    }),
    updatedAtColumn<T>(sortBy.UpdatedAt),
  ];
}
