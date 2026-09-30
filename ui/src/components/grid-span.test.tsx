import { installDomShims } from "@/test/render";
import { MantineProvider } from "@mantine/core";
import { render } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import GridSpan, { resolveGridSpan } from "./grid-span";

beforeAll(installDomShims);
afterEach(() => vi.restoreAllMocks());

// Three 200px columns 16px apart: a row of 632px.
const TRACKS = [200, 200, 200];
const GAP = 16;
const FITS = { span: 1, overflow: false };
const OVERFLOWS = { span: 3, overflow: true };

describe("resolveGridSpan", () => {
  it("spans the fewest columns holding the content", () => {
    expect(resolveGridSpan(TRACKS, GAP, 172, FITS)).toEqual(FITS);
    expect(resolveGridSpan(TRACKS, GAP, 200, FITS)).toEqual(FITS);
    // Just over one column needs the gap and the next one.
    expect(resolveGridSpan(TRACKS, GAP, 201, FITS)).toEqual({
      span: 2,
      overflow: false,
    });
    expect(resolveGridSpan(TRACKS, GAP, 416, FITS)).toEqual({
      span: 2,
      overflow: false,
    });
    expect(resolveGridSpan(TRACKS, GAP, 600, FITS)).toEqual({
      span: 3,
      overflow: false,
    });
  });

  it("takes the whole row, and wraps, when wider than it", () => {
    expect(resolveGridSpan(TRACKS, GAP, 700, FITS)).toEqual(OVERFLOWS);
    // Overflowing content measures as the row (it is capped there)
    // until it fits again.
    expect(resolveGridSpan(TRACKS, GAP, 632, OVERFLOWS)).toEqual(OVERFLOWS);
    expect(resolveGridSpan(TRACKS, GAP, 349, OVERFLOWS)).toEqual({
      span: 2,
      overflow: false,
    });
    // A single column: nothing to span, the content wraps.
    expect(resolveGridSpan([300], GAP, 349, FITS)).toEqual({
      span: 1,
      overflow: true,
    });
  });

  it("never flips between two answers for one width", () => {
    // Content exactly as wide as the row settles either way.
    for (const current of [FITS, OVERFLOWS]) {
      const next = resolveGridSpan(TRACKS, GAP, 632, current);
      expect(resolveGridSpan(TRACKS, GAP, 632, next)).toEqual(next);
    }
  });
});

describe("GridSpan", () => {
  it("spans the parent grid's resolved columns for its width", () => {
    // The grid's own ref attaches after the item's layout effect
    // measured, so the grid is known by its attribute.
    const original = window.getComputedStyle;
    vi.spyOn(window, "getComputedStyle").mockImplementation((element) =>
      element instanceof HTMLElement && element.dataset.testid === "grid"
        ? ({
            gridTemplateColumns: "200px 200px 200px 0px",
            columnGap: "16px",
          } as CSSStyleDeclaration)
        : original(element),
    );
    vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue({
      width: 349,
    } as DOMRect);
    const { getByTestId } = render(
      <MantineProvider env="test">
        <div data-testid="grid">
          <GridSpan>
            <span data-testid="content">controls</span>
          </GridSpan>
        </div>
      </MantineProvider>,
    );
    const item = getByTestId("content").parentElement!;
    expect(item.style.gridColumn).toBe("span 2");
    expect(item.style.width).toBe("max-content");
    expect(item.style.maxWidth).toBe("");
  });
});
