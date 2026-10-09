import { notifications } from "@mantine/notifications";
import { afterEach, describe, expect, it, vi } from "vitest";
import { pathComponentError } from "./names";
import { checkedRename } from "./rename";

vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));

afterEach(() => vi.clearAllMocks());

describe("checkedRename", () => {
  it("tells a name Core would refuse, and sends nothing", async () => {
    const rename = vi.fn(async () => {});
    await checkedRename(pathComponentError, rename)("a/b");
    expect(rename).not.toHaveBeenCalled();
    expect(notifications.show).toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Invalid name",
        message: "Name cannot contain '/'",
      }),
    );
  });

  it("sends a name Core takes", async () => {
    const rename = vi.fn(async () => {});
    await checkedRename(pathComponentError, rename)("app.env");
    expect(rename).toHaveBeenCalledWith("app.env");
    expect(notifications.show).not.toHaveBeenCalled();
  });
});
