import { PAGE_SIZE } from "@/lib/hooks";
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
}: {
  page: number;
  setPage: (page: number) => void;
  /** Row count of the current page (before client side search). */
  count: number | undefined;
}) {
  return (
    <ListPagination
      page={page}
      setPage={setPage}
      count={count ?? 0}
      pageSize={PAGE_SIZE}
    />
  );
}
