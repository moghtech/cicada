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

/** mogh_ui's account menu asks before a switch or a log out of this
 * tab's account, which reloads the page (decision C-E-1). Each test
 * takes the module afresh: a confirmed change leaves the guards
 * disarmed for good (the page is going away). */
describe("confirmAccountChange", () => {
  const fresh = async () => {
    vi.resetModules();
    return await import("./leave-guard");
  };

  it("lets the change through without asking while nothing is unsaved", async () => {
    const { confirmAccountChange, useLeaveGuard } = await fresh();
    const confirm = vi.spyOn(window, "confirm");
    expect(confirmAccountChange({ action: "sign-out-all" })).toBe(true);
    // An edit saved since asks nothing either.
    const { rerender, unmount } = renderHook(
      ({ unsaved }) => useLeaveGuard(unsaved),
      { initialProps: { unsaved: true } },
    );
    rerender({ unsaved: false });
    expect(confirmAccountChange({ action: "switch", userId: "u2" })).toBe(true);
    expect(confirm).not.toHaveBeenCalled();
    unmount();
  });

  it("asks while an edit is unsaved, and keeps the page as it is when refused", async () => {
    const { confirmAccountChange, useLeaveGuard } = await fresh();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    const { unmount } = renderHook(() => useLeaveGuard(true));
    expect(confirmAccountChange({ action: "switch", userId: "u2" })).toBe(
      false,
    );
    expect(confirm).toHaveBeenLastCalledWith(
      "This page has unsaved changes. Discard them and switch accounts?",
    );
    expect(confirmAccountChange({ action: "sign-out", userId: "u1" })).toBe(
      false,
    );
    expect(confirm).toHaveBeenLastCalledWith(
      "This page has unsaved changes. Discard them and log out?",
    );
    // The guard still asks before an unload.
    expect(unloadPrevented()).toBe(true);
    unmount();
  });

  it("disarms the guards once confirmed, so the reload is not asked again", async () => {
    const { confirmAccountChange, useLeaveGuard } = await fresh();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const { unmount } = renderHook(() => useLeaveGuard(true));
    expect(unloadPrevented()).toBe(true);
    expect(confirmAccountChange({ action: "sign-out-all" })).toBe(true);
    expect(unloadPrevented()).toBe(false);
    unmount();
  });
});
