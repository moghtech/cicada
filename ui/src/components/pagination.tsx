import GridSpan from "@/components/grid-span";
import { PAGE_SIZE } from "@/lib/list";
import { Group, Pagination } from "@mantine/core";

/**
 * First / previous / next controls under a DataTable. List responses
 * carry no total, so a full page means there may be a next one.
 * Renders nothing while everything fits on the first page.
 *
 * Only the current page number sits between the arrows: a strip of
 * page numbers would grow with each page visited (the total is never
 * known), moving the next arrow along under the pointer.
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
  const full = (count ?? 0) >= PAGE_SIZE;
  if (!full && page === 0) return null;
  const pagination = (
    <Pagination.Root
      total={full ? page + 2 : page + 1}
      value={page + 1}
      onChange={(page) => setPage(page - 1)}
    >
      <Group gap="0.2rem" justify="center" wrap="nowrap">
        <Pagination.First aria-label="First page" />
        <Pagination.Previous aria-label="Previous page" />
        <Pagination.Control active aria-current="page">
          {page + 1}
        </Pagination.Control>
        <Pagination.Next aria-label="Next page" />
      </Group>
    </Pagination.Root>
  );
  return fitGridColumns ? <GridSpan>{pagination}</GridSpan> : pagination;
}
