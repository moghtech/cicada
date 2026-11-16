import { unloadPrevented } from "@/test/unload";
import { renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { useLeaveGuard } from "./leave-guard";

afterEach(() => vi.restoreAllMocks());

describe("useLeaveGuard", () => {
  it("asks before unloading only while there is an unsaved edit", () => {
    const { rerender, unmount } = renderHook(
      ({ unsaved }) => useLeaveGuard(unsaved),
      { initialProps: { unsaved: false } },
    );
    expect(unloadPrevented()).toBe(false);
    rerender({ unsaved: true });
    expect(unloadPrevented()).toBe(true);
    // Saved or reset.
    rerender({ unsaved: false });
    expect(unloadPrevented()).toBe(false);
    rerender({ unsaved: true });
    expect(unloadPrevented()).toBe(true);
    unmount();
    expect(unloadPrevented()).toBe(false);
  });

  it("registers one handler for an edit, however many renders it takes", () => {
    const add = vi.spyOn(window, "addEventListener");
    const remove = vi.spyOn(window, "removeEventListener");
    const { rerender, unmount } = renderHook(
      ({ unsaved }) => useLeaveGuard(unsaved),
      { initialProps: { unsaved: true } },
    );
    rerender({ unsaved: true });
    rerender({ unsaved: true });
    const unloads = (spy: typeof add) =>
      spy.mock.calls.filter(([type]) => type === "beforeunload");
    expect(unloads(add)).toHaveLength(1);
    unmount();
    expect(unloads(remove)).toHaveLength(1);
    // The handler removed is the one added.
    expect(unloads(remove)[0][1]).toBe(unloads(add)[0][1]);
  });
});
