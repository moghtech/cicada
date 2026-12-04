import { installDomShims, renderApp } from "@/test/render";
import { rowOf } from "@/test/rows";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SigningKeyTable from "./index";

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
    CicadaClient: () => ({
      read: mocks.read,
      write: mocks.write,
      getUser: async () => ({ id: "me", admin: false }),
    }),
  };
});

const KEY: Types.SigningKeyRecord = {
  id: "sigkey_1",
  user: "me",
  name: "terraform",
  public_key: "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
  enabled: true,
  cidr_whitelist: ["10.0.0.0/8"],
  created_at: "2026-09-25T10:00:00Z",
  updated_at: "2026-09-25T10:00:00Z",
};

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "ListSigningKeys":
        return [KEY];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type) =>
    type === "BatchDeleteSigningKeys" ? [KEY] : KEY,
  );
}

describe("SigningKeyTable", () => {
  it("lists the caller's keys by the part of the public key telling them apart", async () => {
    serve();
    renderApp(<SigningKeyTable />);
    const row = await rowOf("terraform");
    // Every Ed25519 key opens with the same 16 characters.
    expect(within(row).getByText("…Gb9ECWmEzf6F…")).toBeInTheDocument();
    expect(within(row).getByText("10.0.0.0/8")).toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledWith("ListSigningKeys", {
      limit: 30,
      page: 0,
      terms: [],
    });
  });

  it("renames a key", async () => {
    serve();
    renderApp(<SigningKeyTable />);
    fireEvent.click(await screen.findByRole("button", { name: "terraform" }));
    const input = await screen.findByRole("textbox", { name: "Name" });
    // The create form's rule: a blank name is refused before sending.
    fireEvent.change(input, { target: { value: "  " } });
    expect(await screen.findByText("Name cannot be empty")).toBeInTheDocument();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(mocks.write).not.toHaveBeenCalled();

    fireEvent.change(input, { target: { value: "ci deploys" } });
    fireEvent.click(screen.getByTitle("Save name"));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSigningKey", {
        id: KEY.id,
        name: "ci deploys",
      }),
    );
    await waitFor(() =>
      expect(
        screen.queryByRole("textbox", { name: "Name" }),
      ).not.toBeInTheDocument(),
    );
  });

  it("keeps the rename open when it fails", async () => {
    serve();
    mocks.write.mockRejectedValue({
      status: 409,
      result: { error: "A signing key with this name already exists" },
    });
    renderApp(<SigningKeyTable />);
    fireEvent.click(await screen.findByRole("button", { name: "terraform" }));
    const input = await screen.findByRole("textbox", { name: "Name" });
    fireEvent.change(input, { target: { value: "taken" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    await waitFor(() => expect(input).toBeEnabled());
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("taken");
  });

  it("shows whether each key is enrolled with its post-quantum key", async () => {
    const enrolled = {
      ...KEY,
      id: "sigkey_2",
      name: "laptop",
      public_key:
        "MCowBQYDK2VwAyEAkm0q3lbBqVgNn6mRzQAQ0UQZdUXBi9wOyKCSi6ijt5s=",
      post_quantum: "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=",
    };
    mocks.read.mockImplementation(async () => [KEY, enrolled]);
    renderApp(<SigningKeyTable />);
    expect(await screen.findByText("Post-Quantum")).toBeInTheDocument();
    const status = async (name: string) =>
      within(await rowOf(name)).getByTestId("post-quantum-status");
    expect(await status("terraform")).toHaveTextContent("Not enrolled");
    expect(await status("laptop")).toHaveTextContent("Enrolled");
  });

  it("disables a key", async () => {
    serve();
    renderApp(<SigningKeyTable />);
    const row = await rowOf("terraform");
    fireEvent.click(within(row).getByRole("switch"));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSigningKey", {
        id: KEY.id,
        enabled: false,
      }),
    );
  });
});
