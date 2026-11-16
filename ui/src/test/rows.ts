import { screen, waitFor } from "@testing-library/react";

/**
 * The table row holding the text `name`, once it is rendered. The text
 * is found and climbed to its row in one step: a page building its
 * DataTable's columns anew on each render (an inline `columns` array)
 * has `flexRender` take each new `cell` function for a new component,
 * so a render in between (a read answering) replaces the cell's
 * contents and leaves an element found before it detached, with no
 * row above it. The row itself stays (keyed by its item).
 */
export async function rowOf(name: string): Promise<HTMLElement> {
  return await waitFor(() => {
    const row = screen.getByText(name).closest("tr");
    if (!row) throw new Error(`No table row holds "${name}" yet`);
    return row;
  });
}
