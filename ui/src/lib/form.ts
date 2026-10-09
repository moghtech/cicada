import type { CSSProperties } from "react";

/**
 * The `styles` of a pills input (a multi select, a tags input) which
 * scrolls its pills sideways rather than growing a line per row of
 * them, as table cells and compact forms need. Spread it, adding the
 * input field's width.
 */
export const SCROLLING_PILLS = {
  pillsList: {
    flexWrap: "nowrap",
    overflowX: "auto",
    scrollbarWidth: "none",
  },
  pill: { flexShrink: 0 },
} satisfies Record<string, CSSProperties>;
