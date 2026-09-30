import { Box } from "@mantine/core";
import { ReactNode, useLayoutEffect, useRef, useState } from "react";

/** How a `GridSpan` sits in its grid: the columns it spans, and
 * whether its content is wider than the whole row (then it spans
 * the row and the content wraps inside). */
export interface GridSpanLayout {
  span: number;
  overflow: boolean;
}

/**
 * The layout for content `width` px wide in a grid with these
 * column `tracks` (px, collapsed ones removed) and column `gap`:
 * the fewest columns whose combined width holds it. `width` is the
 * content's natural width, except when the current layout already
 * `overflow`s: the content is then capped at the row and measures
 * as the row while it still does not fit. Half a pixel of tolerance
 * keeps fractional track widths from flipping the answer.
 */
export function resolveGridSpan(
  tracks: number[],
  gap: number,
  width: number,
  current: GridSpanLayout,
): GridSpanLayout {
  const cols = tracks.length;
  const row = tracks.reduce((sum, track) => sum + track, 0) + gap * (cols - 1);
  const overflows = current.overflow ? width >= row - 0.5 : width > row + 0.5;
  if (overflows) return { span: cols, overflow: true };
  let span = 1;
  for (let fit = tracks[0]; fit + 0.5 < width && span < cols; span++) {
    fit += gap + tracks[span];
  }
  return { span, overflow: false };
}

/**
 * A grid item spanning as many columns of its parent css grid as
 * its content needs, instead of wrapping the content inside one:
 * for controls of a fixed width (pagination) in a grid of equal
 * columns, like a `SimpleGrid` with `minColWidth`, where the column
 * count follows the viewport so no fixed span is right.
 *
 * The item sizes to its content and is remeasured (with the grid's
 * resolved columns) whenever either resizes. Content wider than the
 * whole row takes the row and wraps inside it. The content sits at
 * the start of the spanned area, in line with the other items.
 */
export default function GridSpan({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [layout, setLayout] = useState<GridSpanLayout>({
    span: 1,
    overflow: false,
  });

  useLayoutEffect(() => {
    const item = ref.current;
    const grid = item?.parentElement;
    if (!item || !grid || typeof ResizeObserver === "undefined") return;
    const measure = () => {
      // A laid out grid resolves its template to the track widths
      // in px (auto-fit lists collapsed tracks as 0). Read them with
      // this item on one column: its current span would otherwise
      // add implicit tracks once the grid narrows below it, and the
      // span would never come back down. Hidden, eg. in an inactive
      // tab, the grid keeps the declared value: wait for the resize
      // that shows it.
      const spanning = item.style.gridColumn;
      item.style.gridColumn = "span 1";
      const style = getComputedStyle(grid);
      const tracks = style.gridTemplateColumns
        .split(" ")
        .map(parseFloat)
        .filter((track) => track > 0);
      const gap = parseFloat(style.columnGap) || 0;
      item.style.gridColumn = spanning;
      if (!tracks.length) return;
      const width = item.getBoundingClientRect().width;
      setLayout((current) => {
        const next = resolveGridSpan(tracks, gap, width, current);
        return next.span === current.span && next.overflow === current.overflow
          ? current
          : next;
      });
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(grid);
    observer.observe(item);
    return () => observer.disconnect();
  }, []);

  return (
    <Box
      ref={ref}
      style={{
        gridColumn: `span ${layout.span}`,
        width: "max-content",
        maxWidth: layout.overflow ? "100%" : undefined,
      }}
    >
      {children}
    </Box>
  );
}
