import { CICADA_BASE_URL } from "@/main";
import {
  useMutation,
  useQuery,
  useQueryClient,
  type UseMutationOptions,
  type UseQueryOptions,
} from "@tanstack/react-query";
import {
  CicadaClient,
  Types,
  MoghAuth,
  type ReadResponses,
  type WriteResponses,
} from "cicada_client";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useDebouncedValue } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import type { SortingState } from "@tanstack/react-table";

export function cicada_client() {
  return CicadaClient(CICADA_BASE_URL, {
    type: "jwt",
    params: { jwt: MoghAuth.LOGIN_TOKENS!.jwt() },
  });
}

export function useUser() {
  const userReset = useUserReset();
  const hasJwt = !!MoghAuth.LOGIN_TOKENS!.jwt();

  const query = useQuery({
    queryKey: ["GetUser"],
    queryFn: () => cicada_client().getUser(),
    refetchInterval: 30_000,
    enabled: hasJwt,
  });

  useEffect(() => {
    if (query.data && query.error) {
      userReset();
    }
  }, [query.data, query.error]);

  return query;
}

export function useUserInvalidate() {
  const qc = useQueryClient();
  return () => {
    qc.invalidateQueries({ queryKey: ["GetUser"] });
  };
}

export function useUserReset() {
  const qc = useQueryClient();
  return () => {
    qc.resetQueries({ queryKey: ["GetUser"] });
  };
}

//

export function useRead<
  T extends Types.ReadRequest["type"],
  R extends Extract<Types.ReadRequest, { type: T }>,
  P extends R["params"],
  C extends Omit<
    UseQueryOptions<
      ReadResponses[R["type"]],
      unknown,
      ReadResponses[R["type"]],
      (T | P)[]
    >,
    "queryFn" | "queryKey"
  >,
>(type: T, params: P, config?: C) {
  const hasJwt = !!MoghAuth.LOGIN_TOKENS!.jwt();
  return useQuery({
    queryKey: [type, params],
    queryFn: () => cicada_client().read<T, R>(type, params),
    ...config,
    // Composed after the spread so a caller's `enabled` cannot
    // clobber the JWT gate.
    enabled: hasJwt && (config?.enabled ?? true),
  });
}

export function useInvalidate() {
  const qc = useQueryClient();
  return <
    Type extends Types.ReadRequest["type"],
    Params extends Extract<Types.ReadRequest, { type: Type }>["params"],
  >(
    ...keys: Array<[Type] | [Type, Params]>
  ) => keys.forEach((key) => qc.invalidateQueries({ queryKey: key }));
}

//

export function useWrite<
  T extends Types.WriteRequest["type"],
  R extends Extract<Types.WriteRequest, { type: T }>,
  P extends R["params"],
  C extends Omit<
    UseMutationOptions<WriteResponses[R["type"]], unknown, P, unknown>,
    "mutationKey" | "mutationFn"
  >,
>(type: T, config?: C) {
  return useMutation({
    mutationKey: [type],
    mutationFn: (params: P) => cicada_client().write<T, R>(type, params),
    ...config,
    // Composed after the spread so a caller's `onError` extends
    // (not clobbers) the notification.
    onError: (
      e: { result?: { error?: string; trace?: string[] } },
      v,
      r,
      c,
    ) => {
      console.log("Write error:", e);
      const msg = e.result?.error ?? "Unknown error. See console.";
      const detail = e.result?.trace
        ?.map((msg) => msg[0].toUpperCase() + msg.slice(1))
        .join(" | ");
      let msg_log = msg ? msg[0].toUpperCase() + msg.slice(1) + " | " : "";
      if (detail) {
        msg_log += detail + " | ";
      }
      notifications.show({
        title: `Write request ${type} failed`,
        message: `${msg_log}See console for details`,
        color: "red",
      });
      config?.onError && config.onError(e, v, r, c);
    },
  });
}

export function useSetTitle(more?: string) {
  const info = useRead("GetCoreInfo", {}).data;
  const title = more ? `${more} | ${info?.title}` : info?.title;
  useEffect(() => {
    if (title) {
      document.title = title;
    }
  }, [title]);
}

// ============== LIST PARAMS ==============

/** Matches the server's default `List*` page size. */
export const PAGE_SIZE = 30;

/**
 * Page + server-side sort state for a paginated `List*` table.
 * Spread `params` into the request and `tableSortProps` into the
 * `DataTable`. `sortKeys` are the request's sortable column ids
 * (`Object.values(Types.XSortBy)`, which the table's sortable
 * column ids match — a client-only column never reaches the
 * server); they must be a per-page constant. `deps` are filters
 * feeding the same query; when one changes, the page resets to
 * the first. A sort change resets it in the same render, so no
 * request goes out for a stale page of the new ordering. No
 * sorted column means the server default order, so the table's
 * asc -> desc -> unsorted cycle round-trips cleanly.
 */
export function usePagination<S extends string>({
  sortKeys,
  deps = [],
}: { sortKeys?: S[]; deps?: unknown[] } = {}) {
  const [page, setPage] = useState(0);
  useEffect(() => {
    setPage(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  const [sort, setSort] = useState<{
    sort_by?: S;
    sort_desc?: boolean;
  }>({});
  const sortRef = useRef(sort);
  const onSortingStateChange = useCallback(
    (sorting: SortingState) => {
      const s = sorting.find((s) => sortKeys?.includes(s.id as S));
      const next = s
        ? { sort_by: s.id as S, sort_desc: s.desc }
        : {};
      const prev = sortRef.current;
      if (
        prev.sort_by === next.sort_by &&
        prev.sort_desc === next.sort_desc
      ) {
        return;
      }
      sortRef.current = next;
      setSort(next);
      setPage(0);
    },
    // The sort keys are a per-page constant (enum values).
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );
  // Stable identity, so pages can list it in the deps of a
  // memoized table without re-rendering on every keystroke.
  const tableSortProps = useMemo(
    () =>
      sortKeys ? { manualSorting: true, onSortingStateChange } : {},
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [onSortingStateChange],
  );

  return {
    page,
    setPage,
    tableSortProps,
    params: { limit: PAGE_SIZE, page, ...sort },
  };
}

/**
 * [usePagination] plus server-side search: `terms` are the
 * debounced search split on whitespace (the server matches names
 * containing every term, like `filterBySplit` did client side),
 * and the page resets when the search changes too.
 */
export function useListParams<S extends string>({
  sortKeys,
  deps = [],
}: { sortKeys?: S[]; deps?: unknown[] } = {}) {
  const [search, setSearch] = useState("");
  const [debounced] = useDebouncedValue(search, 200);
  const terms = useMemo(
    () => debounced.split(" ").filter(Boolean),
    [debounced],
  );
  const { page, setPage, params, tableSortProps } = usePagination({
    sortKeys,
    deps: [debounced, ...deps],
  });
  return {
    search,
    setSearch,
    page,
    setPage,
    tableSortProps,
    params: { terms, ...params },
  };
}

/** The option page size for search driven selector dropdowns. */
export const SELECTOR_LIMIT = 10;

/**
 * Server-driven option search for selector dropdowns: the
 * (debounced) search input becomes the request's `terms`, options
 * capped at [SELECTOR_LIMIT]. Spread the result into the List*
 * request params.
 */
export function useSelectorSearch(search: string) {
  const [debounced] = useDebouncedValue(search, 200);
  const terms = useMemo(
    () => debounced.split(" ").filter(Boolean),
    [debounced],
  );
  return { terms, limit: SELECTOR_LIMIT };
}


/** The node's ancestor folders (excluding the root), walked up
 * the parent chain. Shared by the breadcrumbs and the repo deep
 * links (same query key, so the walk runs once per node). */
export function useNodeAncestors(node: Types.NodeEntity | undefined) {
  return useQuery({
    queryKey: ["NodeAncestors", node?.filesystem, node?.inode],
    enabled: !!node,
    queryFn: async () => {
      const chain: { inode: number; name: string }[] = [];
      let parent = node!.parent;
      while (parent > 1) {
        const n = await cicada_client().read("FindNode", {
          filesystem: node!.filesystem,
          inode: parent,
          interpolated: false,
        });
        chain.unshift({ inode: n.inode, name: n.name });
        parent = n.parent;
      }
      return chain;
    },
  });
}
