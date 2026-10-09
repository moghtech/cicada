import { useRead } from "@/lib/hooks";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateApiKey from "./api-key";
import { credentialNameError } from "./credential-fields";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  manage: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

// mogh_ui's `useManageAuth` posts through the auth client.
vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
  MoghAuthClient: () => ({ manage: mocks.manage }),
  isReauthenticationRequired: () => false,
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
      getUser: async () => ({ id: "user", admin: false, super_admin: false }),
    }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

/** The dashboard's counts, read next to the form. */
function Counts() {
  useRead("GetCounts", {});
  return null;
}

describe("CreateApiKey", () => {
  it("refreshes the dashboard counts with the new key", async () => {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetCounts":
          return {};
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    mocks.manage.mockResolvedValue({ key: "K_a_K", secret: "S_b_S" });
    renderApp(
      <>
        <Counts />
        <CreateApiKey />
      </>,
    );
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetCounts", {}),
    );
    fireEvent.click(screen.getByRole("button", { name: "Create Api Key" }));
    fireEvent.change(await screen.findByLabelText(/^Name/), {
      target: { value: "ci" },
    });
    const submit = screen
      .getAllByRole("button", { name: "Create Api Key" })
      .at(-1)!;
    await waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);
    expect(await screen.findByDisplayValue("S_b_S")).toBeInTheDocument();
    await waitFor(() =>
      expect(
        mocks.read.mock.calls.filter(([type]) => type === "GetCounts"),
      ).toHaveLength(2),
    );
  });
});

describe("CreateApiKey secret", () => {
  it("is shown from the form's state only: the mutation lets go of it", async () => {
    mocks.read.mockResolvedValue({ title: "Cicada" });
    mocks.manage.mockResolvedValue({ key: "K_a_K", secret: "S_b_S" });
    let client: QueryClient | undefined;
    function Probe() {
      client = useQueryClient();
      return null;
    }
    renderApp(
      <>
        <Probe />
        <CreateApiKey />
      </>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Create Api Key" }));
    fireEvent.change(await screen.findByLabelText(/^Name/), {
      target: { value: "ci" },
    });
    const submit = screen
      .getAllByRole("button", { name: "Create Api Key" })
      .at(-1)!;
    await waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);
    expect(await screen.findByDisplayValue("S_b_S")).toBeInTheDocument();
    await waitFor(() =>
      expect(client!.getMutationCache().getAll()).toHaveLength(0),
    );
    // Still shown.
    expect(screen.getByDisplayValue("S_b_S")).toBeInTheDocument();
  });
});

describe("credentialNameError", () => {
  it.each([
    ["an empty name", "", "Name cannot be empty"],
    ["a blank name", "   ", "Name cannot be empty"],
    ["a name over 200 characters", "x".repeat(201), /at most 200/],
  ])("refuses %s", (_, name, error) =>
    expect(credentialNameError(name)).toMatch(error),
  );

  it("takes a name of 200 characters", () =>
    expect(credentialNameError("x".repeat(200))).toBeNull());
});
