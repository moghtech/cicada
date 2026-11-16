import { notifications } from "@mantine/notifications";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MyAccess } from "./access";
import { refuseNoGroups } from "./principal-groups";

vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));

/** A member holding `device:update` on `ids`, or on every group. */
const member = (ids: string[] | "all"): MyAccess => ({
  admin: false,
  loaded: true,
  grants: [
    {
      capability: "device:update",
      all: ids === "all",
      ids: ids === "all" ? [] : ids,
    } as MyAccess["grants"][number],
  ],
});

afterEach(() => vi.clearAllMocks());

describe("refuseNoGroups", () => {
  it("refuses no group to a client managing some groups, saying why", () => {
    expect(refuseNoGroups(member(["ops"]), "device:update", [])).toBe(true);
    expect(notifications.show).toHaveBeenCalledWith({
      message: "Pick at least one of your managed groups.",
      color: "red",
    });
  });

  it("lets every group's manager and an admin leave none", () => {
    expect(refuseNoGroups(member("all"), "device:update", [])).toBe(false);
    const admin: MyAccess = { admin: true, loaded: true, grants: [] };
    expect(refuseNoGroups(admin, "device:update", [])).toBe(false);
    expect(notifications.show).not.toHaveBeenCalled();
  });

  it("passes groups kept or not edited", () => {
    expect(refuseNoGroups(member(["ops"]), "device:update", ["ops"])).toBe(
      false,
    );
    expect(refuseNoGroups(member(["ops"]), "device:update", undefined)).toBe(
      false,
    );
    expect(notifications.show).not.toHaveBeenCalled();
  });
});
