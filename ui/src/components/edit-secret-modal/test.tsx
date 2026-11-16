import { installDomShims, renderApp } from "@/test/render";
import { unloadPrevented } from "@/test/unload";
import {
  act,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EditSecretModal from "./index";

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

/** The reads made, by type. */
const reads = () => mocks.read.mock.calls.map(([type]) => type);

/** The listed Memory key `k1`, awaiting initialization. */
const MEM_KEY = {
  id: "k1",
  name: "mem-key",
  kind: Types.EncryptionKeyKind.Memory,
  initialized: false,
};

/** Core's answer to GetSecret while the secret's key awaits
 * initialization: a 409, never the secret without its value. */
const AWAITS_KEY = {
  status: 409,
  result: {
    error:
      "Encryption key 'mem-key' awaits initialization: the value of secret 'DB_URL' cannot be read until it is initialized",
    trace: ["Encryption key not initialized"],
  },
};

/** Core's reads: GetSecret answering `secret` (or throwing it as a
 * failure), the listing of MEM_KEY, and the viewer's grants. */
function serve({
  secret,
  grants = [],
}: {
  secret?: unknown;
  grants?: string[];
}) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetSecret":
        if (secret && typeof secret === "object" && "status" in secret) {
          throw secret;
        }
        return secret;
      case "ListEncryptionKeys":
        return [MEM_KEY];
      case "GetMyAccess":
        return {
          admin: false,
          grants: grants.map((capability) => ({
            capability,
            all: true,
            ids: [],
          })),
        };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** Opens the modal with `secret:read` / `secret:update` as given, on
 * a secret under `encryptionKey` as its row names it. */
function open({
  read = true,
  update = true,
  encryptionKey,
  encryptionKeyName,
}: {
  read?: boolean;
  update?: boolean;
  encryptionKey?: string;
  encryptionKeyName?: string;
} = {}) {
  renderApp(
    <EditSecretModal
      id="s1"
      name="DB_URL"
      environment="app"
      encryptionKey={encryptionKey}
      encryptionKeyName={encryptionKeyName}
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
  /** An unreachable KMS: Core answers the read 503. */
  it("shows a failed read, never an empty secret to save over it", async () => {
    serve({
      secret: { status: 503, result: { error: "The KMS is unreachable" } },
    });
    const dialog = await open();
    expect(
      await within(dialog).findByText("The KMS is unreachable"),
    ).toBeInTheDocument();
    expect(within(dialog).queryByRole("textbox")).not.toBeInTheDocument();
    expect(
      within(dialog).queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
  });

  /** Core answers GetSecret 409 while the secret's key awaits
   * initialization (a Memory key after a restart): the row names the
   * key. */
  it.each([
    ["a writer", true],
    ["a reader", false],
  ])("shows %s the missing key, never an empty secret", async (_, update) => {
    serve({ secret: AWAITS_KEY, grants: ["encryption_key:list"] });
    const dialog = await open({ update, encryptionKey: "k1" });
    expect(
      await within(dialog).findByText(/missing encryption key/),
    ).toBeInTheDocument();
    // The key's state, not a failed read.
    expect(
      within(dialog).queryByText(/cannot be read until/),
    ).not.toBeInTheDocument();
    expect(await within(dialog).findByText("mem-key")).toBeInTheDocument();
    // The listing names a Memory key: what its Initialize takes.
    expect(
      within(dialog).getByText(/takes encryption_key:initialize on it/),
    ).toBeInTheDocument();
    expect(within(dialog).queryByRole("textbox")).not.toBeInTheDocument();
    expect(
      within(dialog).queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
  });

  /** The key listing takes `encryption_key:list` (Core answers 403
   * without it): the secret's row names the key instead. */
  it("names the missing key from the row without encryption_key:list", async () => {
    serve({ secret: AWAITS_KEY });
    const dialog = await open({
      encryptionKey: "k1",
      encryptionKeyName: "mem-key",
    });
    expect(
      await within(dialog).findByText(/missing encryption key/),
    ).toBeInTheDocument();
    expect(within(dialog).getByText("mem-key")).toBeInTheDocument();
    expect(within(dialog).queryByRole("textbox")).not.toBeInTheDocument();
    await waitFor(() => expect(reads()).toContain("GetMyAccess"));
    expect(reads()).not.toContain("ListEncryptionKeys");
  });

  /** A write-only client reads no value: the listing tells it the
   * key awaits initialization, which Core would refuse a new value
   * under. */
  it("shows a write-only client the missing key, offering no value to set", async () => {
    serve({ grants: ["encryption_key:list"] });
    const dialog = await open({
      read: false,
      encryptionKey: "k1",
      encryptionKeyName: "mem-key",
    });
    expect(
      await within(dialog).findByText(/missing encryption key/),
    ).toBeInTheDocument();
    expect(within(dialog).getByText("mem-key")).toBeInTheDocument();
    expect(within(dialog).queryByRole("textbox")).not.toBeInTheDocument();
    expect(
      within(dialog).queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
    expect(reads()).not.toContain("GetSecret");
  });

  it("reads nothing before it opens", async () => {
    serve({ secret: { id: "s1", data: "postgres://a" } });
    renderApp(
      <EditSecretModal id="s1" name="DB_URL" environment="app" read update />,
    );
    expect(screen.getByRole("button", { name: "Edit" })).toBeInTheDocument();
    // A read would have started by now.
    await act(() => new Promise((resolve) => setTimeout(resolve, 20)));
    expect(reads()).toEqual([]);
  });

  it("never hands the value to the spellchecker or autofill", async () => {
    mocks.read.mockResolvedValue({ id: "s1", data: "postgres://a" });
    const dialog = await open();
    const data = await within(dialog).findByRole("textbox", {
      name: "DB_URL data",
    });
    expect(data).toHaveAttribute("spellcheck", "false");
    expect(data).toHaveAttribute("autocomplete", "off");
    expect(data).toHaveAttribute("autocorrect", "off");
    expect(data).toHaveAttribute("autocapitalize", "off");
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

  /** The edit lives only in memory: a reload loses it. */
  it("asks before unloading while the value holds an unsaved edit", async () => {
    mocks.read.mockResolvedValue({ id: "s1", data: "postgres://a" });
    mocks.write.mockResolvedValue({ id: "s1" });
    const dialog = await open();
    const data = await within(dialog).findByRole("textbox", {
      name: "DB_URL data",
    });
    expect(unloadPrevented()).toBe(false);
    fireEvent.change(data, { target: { value: "postgres://b" } });
    expect(unloadPrevented()).toBe(true);
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretData", {
        id: "s1",
        data: "postgres://b",
      }),
    );
    await waitFor(() => expect(unloadPrevented()).toBe(false));

    // Closing the modal drops an edit, and with it the guard.
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    fireEvent.change(
      await within(await screen.findByRole("dialog")).findByRole("textbox", {
        name: "DB_URL data",
      }),
      { target: { value: "postgres://c" } },
    );
    expect(unloadPrevented()).toBe(true);
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
    await waitFor(() => expect(unloadPrevented()).toBe(false));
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
