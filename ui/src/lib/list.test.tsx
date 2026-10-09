import { act, renderHook } from "@testing-library/react";
import { useEffect } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  PAGE_SIZE,
  createdAtColumn,
  timestampColumns,
  useListPage,
} from "./list";

type SortKey = "Name" | "CreatedAt" | "UpdatedAt";
const SORT_KEYS: SortKey[] = ["Name", "CreatedAt", "UpdatedAt"];

/** `useDebouncedValue` debounces the search over a real timer. */
const DEBOUNCE_MS = 200;

describe("useListPage", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** Renders the hook, recording the params of every *committed*
   * render (as an effect: a request only goes out for a committed
   * render, and a render discarded by a state update during render
   * never commits). */
  function renderList(initialDeps: unknown[] = []) {
    const committed: { page: number; terms?: string[] }[] = [];
    const hook = renderHook(
      ({ deps }: { deps: unknown[] }) => {
        const list = useListPage({
          tableKey: "test-table",
          sortKeys: SORT_KEYS,
          deps,
        });
        useEffect(() => {
          committed.push(list.params);
        });
        return list;
      },
      { initialProps: { deps: initialDeps } },
    );
    return { ...hook, committed };
  }

  it("carries the page size and no sort by default", () => {
    const { result } = renderList();
    expect(result.current.params).toEqual({
      limit: PAGE_SIZE,
      page: 0,
      terms: [],
    });
    expect(result.current.tableSortProps.manualSorting).toBe(true);
  });

  it("resets the page to 0 in the same render a dep changes", () => {
    const { result, rerender, committed } = renderList(["filter-a"]);
    act(() => result.current.setPage(2));
    expect(result.current.params.page).toBe(2);

    const before = committed.length;
    rerender({ deps: ["filter-b"] });

    expect(result.current.params.page).toBe(0);
    // The first committed render after the change already requests
    // page 0: nothing went out for page 2 of the new filter.
    const after = committed.slice(before);
    expect(after.length).toBeGreaterThan(0);
    expect(after[0].page).toBe(0);
    expect(after.every((p) => p.page === 0)).toBe(true);
  });

  it("keeps the page when deps are equal by value", () => {
    const { result, rerender } = renderList([{ kind: "x" }]);
    act(() => result.current.setPage(3));
    rerender({ deps: [{ kind: "x" }] });
    expect(result.current.params.page).toBe(3);
  });

  it("resets the page when the (debounced) search changes", () => {
    const { result, committed } = renderList();
    act(() => result.current.setPage(4));
    act(() => result.current.setSearch("foo  bar"));
    // Not debounced yet: the old listing is still requested.
    expect(result.current.params).toMatchObject({ page: 4, terms: [] });

    const before = committed.length;
    act(() => {
      vi.advanceTimersByTime(DEBOUNCE_MS);
    });
    expect(result.current.params).toMatchObject({
      page: 0,
      terms: ["foo", "bar"],
    });
    const after = committed.slice(before);
    expect(after[0]).toMatchObject({ page: 0, terms: ["foo", "bar"] });
    expect(after.some((p) => p.page === 4 && p.terms?.length)).toBe(false);
  });

  it("resets the selection when the page, sort or search changes", () => {
    const { result } = renderList();
    const select = () => act(() => result.current.setSelected({ a: true }));

    select();
    expect(result.current.selectedIds).toEqual(["a"]);
    act(() => result.current.setPage(1));
    expect(result.current.selected).toEqual({});

    select();
    act(() =>
      result.current.tableSortProps.onSortingStateChange!([
        { id: "Name", desc: false },
      ]),
    );
    expect(result.current.selected).toEqual({});

    select();
    act(() => result.current.setSearch("q"));
    act(() => {
      vi.advanceTimersByTime(DEBOUNCE_MS);
    });
    expect(result.current.selected).toEqual({});
  });

  it("keeps the selection across unrelated re-renders", () => {
    const { result, rerender } = renderList(["dep"]);
    act(() => result.current.setSelected({ a: true, b: true }));
    rerender({ deps: ["dep"] });
    rerender({ deps: ["dep"] });
    expect(result.current.selectedIds).toEqual(["a", "b"]);
    expect(result.current.selectOptions.state[0]).toEqual({
      a: true,
      b: true,
    });
    // The table reporting the sort it already has (as it does on
    // mount) is not a change either.
    act(() => result.current.tableSortProps.onSortingStateChange!([]));
    expect(result.current.selectedIds).toEqual(["a", "b"]);
  });

  it("searches through the given search state", () => {
    const setSearch = vi.fn();
    const { result, rerender } = renderHook(
      ({ search }: { search: string }) =>
        useListPage({
          tableKey: "test-table",
          sortKeys: SORT_KEYS,
          searchState: [search, setSearch],
        }),
      { initialProps: { search: "foo" } },
    );
    // The owner's value is the search, and already in the first
    // request's terms (a linked view searches from the start).
    expect(result.current.search).toBe("foo");
    expect(result.current.params.terms).toEqual(["foo"]);
    // Typing goes to the owner; its new value comes back debounced.
    act(() => result.current.setSearch("bar"));
    expect(setSearch).toHaveBeenCalledWith("bar");
    rerender({ search: "bar" });
    expect(result.current.params.terms).toEqual(["foo"]);
    act(() => {
      vi.advanceTimersByTime(DEBOUNCE_MS);
    });
    expect(result.current.params).toMatchObject({
      page: 0,
      terms: ["bar"],
    });
  });

  it("holds the search to Core's 10 terms of 256 characters", () => {
    const { result } = renderList();
    // 12 terms, the first 300 characters long.
    act(() =>
      result.current.setSearch(`${"y".repeat(300)} a b c d e f g h i j k`),
    );
    // As typed: the input stops where Core would refuse the search.
    expect(result.current.search).toBe(`${"y".repeat(256)} a b c d e f g h i `);
    act(() => {
      vi.advanceTimersByTime(DEBOUNCE_MS);
    });
    expect(result.current.params.terms).toEqual([
      "y".repeat(256),
      ..."abcdefghi".split(""),
    ]);
  });

  it("sends a linked search within the caps too", () => {
    // A search the page owns (the logs page's url) wasn't typed here:
    // its request is held to the caps all the same.
    const words = Array.from({ length: 12 }, (_, i) => `w${i}`);
    const { result } = renderHook(() =>
      useListPage({
        tableKey: "test-table",
        searchState: [words.join(" "), vi.fn()],
      }),
    );
    expect(result.current.params.terms).toEqual(words.slice(0, 10));
  });

  it("sends no terms with search: false", () => {
    const { result } = renderHook(() =>
      useListPage({ tableKey: "t", sortKeys: SORT_KEYS, search: false }),
    );
    expect(result.current.params).toEqual({ limit: PAGE_SIZE, page: 0 });
    expect("terms" in result.current.params).toBe(false);
    expect("search" in result.current).toBe(false);
  });

  describe("stored sort", () => {
    it("seeds the sort from the DataTable's localStorage entry", () => {
      // `DataTable` persists its tanstack `SortingState` under
      // `data-table-<tableKey>`.
      localStorage.setItem(
        "data-table-test-table",
        JSON.stringify([{ id: "CreatedAt", desc: true }]),
      );
      const { result, committed } = renderList();
      expect(result.current.params).toMatchObject({
        sort_by: "CreatedAt",
        sort_desc: true,
      });
      expect(committed[0]).toMatchObject({ sort_by: "CreatedAt" });
    });

    it("ignores a stored sort on a client-only column", () => {
      localStorage.setItem(
        "data-table-test-table",
        JSON.stringify([{ id: "status", desc: false }]),
      );
      const { result } = renderList();
      expect(result.current.params).not.toHaveProperty("sort_by");
      expect(result.current.params).not.toHaveProperty("sort_desc");
    });

    it("ignores malformed and non-array entries", () => {
      localStorage.setItem("data-table-test-table", "{not json");
      expect(() => renderList()).not.toThrow();
      expect(renderList().result.current.params).not.toHaveProperty("sort_by");

      localStorage.setItem("data-table-test-table", JSON.stringify({ x: 1 }));
      expect(renderList().result.current.params).not.toHaveProperty("sort_by");
    });

    it("never seeds a sort (nor manual sorting) without sort keys", () => {
      localStorage.setItem(
        "data-table-plain",
        JSON.stringify([{ id: "Name", desc: false }]),
      );
      const { result } = renderHook(() => useListPage({ tableKey: "plain" }));
      expect(result.current.params).toEqual({
        limit: PAGE_SIZE,
        page: 0,
        terms: [],
      });
      expect(result.current.tableSortProps).toEqual({});
    });
  });

  it("sends sort_desc explicitly on every sort change and resets the page", () => {
    const { result } = renderList();
    const sort = (state: { id: string; desc: boolean }[]) =>
      act(() => result.current.tableSortProps.onSortingStateChange!(state));

    act(() => result.current.setPage(2));
    sort([{ id: "Name", desc: false }]);
    expect(result.current.params).toMatchObject({
      page: 0,
      sort_by: "Name",
      sort_desc: false,
    });

    act(() => result.current.setPage(1));
    sort([{ id: "Name", desc: true }]);
    expect(result.current.params).toMatchObject({
      page: 0,
      sort_by: "Name",
      sort_desc: true,
    });

    // Back to unsorted: the server default order, no sort keys sent.
    sort([]);
    expect(result.current.params).not.toHaveProperty("sort_by");
    expect(result.current.params).not.toHaveProperty("sort_desc");

    // A client-only column ahead of a server one: the server one wins.
    sort([
      { id: "status", desc: true },
      { id: "UpdatedAt", desc: false },
    ]);
    expect(result.current.params).toMatchObject({
      sort_by: "UpdatedAt",
      sort_desc: false,
    });
  });

  it("keeps tableSortProps identity stable across renders", () => {
    const { result, rerender } = renderList();
    const first = result.current.tableSortProps;
    act(() => result.current.setPage(1));
    rerender({ deps: ["other"] });
    expect(result.current.tableSortProps).toBe(first);
  });
});

describe("timestamp columns", () => {
  const SORT_BY = { CreatedAt: "CreatedAt", UpdatedAt: "UpdatedAt" };

  it("uses the sort enum values as column ids", () => {
    const [created, updated] = timestampColumns(SORT_BY);
    expect(created.id).toBe("CreatedAt");
    expect(updated.id).toBe("UpdatedAt");
    expect(created).toMatchObject({ accessorKey: "created_at" });
    expect(updated).toMatchObject({ accessorKey: "updated_at" });
  });

  it("sorts created descending first by default, ascending on request", () => {
    expect(timestampColumns(SORT_BY)[0].sortDescFirst).toBe(true);
    expect(
      timestampColumns(SORT_BY, { createdDescFirst: false })[0].sortDescFirst,
    ).toBe(false);
    expect(createdAtColumn("CreatedAt").sortDescFirst).toBe(true);
    expect(
      createdAtColumn("CreatedAt", { sortDescFirst: false }).sortDescFirst,
    ).toBe(false);
  });

  it("always sorts updated descending first", () => {
    expect(timestampColumns(SORT_BY)[1].sortDescFirst).toBe(true);
    expect(
      timestampColumns(SORT_BY, { createdDescFirst: false })[1].sortDescFirst,
    ).toBe(true);
  });
});
