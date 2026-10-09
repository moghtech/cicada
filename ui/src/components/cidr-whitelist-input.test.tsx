import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { CidrWhitelistCell } from "./cidr-whitelist-input";

beforeAll(installDomShims);

/** Opens the editor, adds `entry` and saves. */
async function save(entry: string) {
  fireEvent.click(screen.getByRole("button", { name: /All ips/ }));
  const input = await screen.findByPlaceholderText("All ips allowed");
  fireEvent.change(input, { target: { value: entry } });
  fireEvent.keyDown(input, { key: "Enter" });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
}

describe("CidrWhitelistCell", () => {
  it("keeps the editor open when the save is refused", async () => {
    const onSave = vi.fn(() => Promise.reject({ status: 400 }));
    renderApp(<CidrWhitelistCell value={[]} onSave={onSave} />);
    await save("10.0.0.300/8");
    await waitFor(() => expect(onSave).toHaveBeenCalledWith(["10.0.0.300/8"]));
    // The list is still there to fix.
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Save" })).toBeEnabled(),
    );
    expect(screen.getByText("10.0.0.300/8")).toBeInTheDocument();
  });

  it("closes once the save went through", async () => {
    const onSave = vi.fn(() => Promise.resolve());
    renderApp(<CidrWhitelistCell value={[]} onSave={onSave} />);
    await save("10.0.0.0/8");
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Save" }),
      ).not.toBeInTheDocument(),
    );
  });
});
