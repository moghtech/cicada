import GridSpan from "@/components/grid-span";
import { PAGE_SIZE } from "@/lib/list";
import { ListPagination } from "mogh_ui";

/**
 * Previous / next controls under a DataTable. List responses carry
 * no total, so a full page means there may be a next one. Renders
 * nothing while everything fits on the first page.
 */
export function TablePagination({
  page,
  setPage,
  count,
  fitGridColumns,
}: {
  page: number;
  setPage: (page: number) => void;
  /** Row count of the current page (before client side search). */
  count: number | undefined;
  /** Inside a css grid of equal columns (a `SimpleGrid` with
   * `minColWidth`): span as many columns as the controls need,
   * instead of wrapping them inside one. */
  fitGridColumns?: boolean;
}) {
  // ListPagination's own rule, applied here too so the grid is not
  // left an empty cell.
  if ((count ?? 0) < PAGE_SIZE && page === 0) return null;
  const pagination = (
    <ListPagination
      page={page}
      setPage={setPage}
      count={count ?? 0}
      pageSize={PAGE_SIZE}
    />
  );
  return fitGridColumns ? <GridSpan>{pagination}</GridSpan> : pagination;
}
