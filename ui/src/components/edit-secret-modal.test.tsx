import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EditSecretModal from "./edit-secret-modal";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({ read: mocks.read, write: mocks.write }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

/** Opens the modal with `secret:read` / `secret:update` as given. */
function open({ read = true, update = true } = {}) {
  renderApp(
    <EditSecretModal
      id="s1"
      name="DB_URL"
      environment="app"
      read={read}
      update={update}
    />,
  );
  fireEvent.click(
    screen.getByRole("button", {
      name: !read ? "Set value" : update ? "Edit" : "View",
    }),
  );
  return screen.findByRole("dialog");
}

describe("EditSecretModal", () => {
  it("shows a failed read, never an empty secret to save over it", async () => {
    mocks.read.mockRejectedValue({
      status: 409,
      result: { error: "Encryption key 'mem' awaits initialization" },
    });
    const dialog = await open();
    expect(
      await within(dialog).findByText(/awaits initialization/),
    ).toBeInTheDocument();
    expect(within(dialog).queryByRole("textbox")).not.toBeInTheDocument();
    expect(
      within(dialog).queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
  });

  it("saves the edited value", async () => {
    mocks.read.mockResolvedValue({ id: "s1", data: "postgres://a" });
    mocks.write.mockResolvedValue({ id: "s1" });
    const dialog = await open();
    const data = await within(dialog).findByRole("textbox", {
      name: "DB_URL data",
    });
    expect(data).toHaveValue("postgres://a");
    fireEvent.change(data, { target: { value: "postgres://b" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretData", {
        id: "s1",
        data: "postgres://b",
      }),
    );
  });

  it("only shows the value to a reader", async () => {
    mocks.read.mockResolvedValue({ id: "s1", data: "postgres://a" });
    const dialog = await open({ update: false });
    expect(
      await within(dialog).findByRole("textbox", { name: "DB_URL data" }),
    ).toHaveAttribute("readonly");
    expect(
      within(dialog).queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
  });

  /** Write does not imply read: `secret:update` alone replaces the
   * value unseen. */
  it("sets a new value without reading the current one", async () => {
    mocks.write.mockResolvedValue({ id: "s1" });
    const dialog = await open({ read: false });
    const data = within(dialog).getByRole("textbox", { name: "DB_URL data" });
    expect(data).toHaveValue("");
    expect(within(dialog).getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(data, { target: { value: "postgres://b" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretData", {
        id: "s1",
        data: "postgres://b",
      }),
    );
    expect(mocks.read).not.toHaveBeenCalledWith("GetSecret", expect.anything());
  });

  it("offers nothing without reading or updating", () => {
    renderApp(
      <EditSecretModal
        id="s1"
        name="DB_URL"
        environment="app"
        read={false}
        update={false}
      />,
    );
    expect(screen.getByText("Value hidden")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
