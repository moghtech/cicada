import { installDomShims } from "@/test/render";
import { PAGE_SIZE } from "@/lib/list";
import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { TablePagination } from "./pagination";

beforeAll(installDomShims);

function renderPagination(page: number, count: number) {
  const setPage = vi.fn();
  const { container } = render(
    <MantineProvider>
      <TablePagination page={page} setPage={setPage} count={count} />
    </MantineProvider>,
  );
  return { setPage, container };
}

describe("TablePagination", () => {
  it("renders nothing while everything fits on the first page", () => {
    const { container } = renderPagination(0, PAGE_SIZE - 1);
    expect(container.querySelector("button")).toBeNull();
  });

  it("keeps the same controls on every page", () => {
    for (const page of [0, 3, 12]) {
      const { container } = renderPagination(page, PAGE_SIZE);
      const buttons = [...container.querySelectorAll("button")].map(
        (b) => b.getAttribute("aria-label") ?? b.textContent,
      );
      expect(buttons).toEqual([
        "First page",
        "Previous page",
        String(page + 1),
        "Next page",
      ]);
      container.remove();
    }
  });

  it("moves between pages", () => {
    const { setPage } = renderPagination(3, PAGE_SIZE);
    fireEvent.click(screen.getByLabelText("Next page"));
    expect(setPage).toHaveBeenLastCalledWith(4);
    fireEvent.click(screen.getByLabelText("Previous page"));
    expect(setPage).toHaveBeenLastCalledWith(2);
    fireEvent.click(screen.getByLabelText("First page"));
    expect(setPage).toHaveBeenLastCalledWith(0);
  });

  it("disables next on a partial last page", () => {
    renderPagination(2, PAGE_SIZE - 1);
    expect(screen.getByLabelText("Next page")).toBeDisabled();
    expect(screen.getByLabelText("Previous page")).toBeEnabled();
  });
});
