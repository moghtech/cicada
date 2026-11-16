import { draftStorageKey } from "@/lib/drafts";
import { useRead } from "@/lib/hooks";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateApiKey from "./index";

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
      getUser: async () => ({ id: "user", admin: false }),
    }),
  };
});

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey("test-user", "create-api-key-draft-v1");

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

describe("CreateApiKey name", () => {
  it("follows the server's rule: not blank, at most 200 characters", async () => {
    mocks.read.mockResolvedValue({ title: "Cicada" });
    renderApp(<CreateApiKey />);
    fireEvent.click(screen.getByRole("button", { name: "Create Api Key" }));
    const name = await screen.findByLabelText(/^Name/);
    const submit = () =>
      screen.getAllByRole("button", { name: "Create Api Key" }).at(-1)!;
    for (const [value, valid] of [
      ["ci", true],
      ["   ", false],
      ["x".repeat(201), false],
      ["x".repeat(200), true],
    ] as const) {
      fireEvent.change(name, { target: { value } });
      await waitFor(() =>
        valid
          ? expect(submit()).toBeEnabled()
          : expect(submit()).toBeDisabled(),
      );
    }
    expect(mocks.manage).not.toHaveBeenCalled();
  });
});

describe("CreateApiKey draft", () => {
  async function openForm() {
    mocks.read.mockResolvedValue({ title: "Cicada" });
    mocks.manage.mockResolvedValue({ key: "K_a_K", secret: "S_b_S" });
    renderApp(<CreateApiKey />);
    fireEvent.click(screen.getByRole("button", { name: "Create Api Key" }));
    return screen.findByLabelText(/^Name/);
  }
  /** The popover's button (the first of that name: the form's
   * submit shares it while open). */
  const open = () =>
    screen.getAllByRole("button", { name: "Create Api Key" })[0];
  const submit = () =>
    screen.getAllByRole("button", { name: "Create Api Key" }).at(-1)!;

  it("keeps the form across a close (the login prompt's page away), until the key is created", async () => {
    fireEvent.change(await openForm(), { target: { value: "ci" } });
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!)).toEqual({
        name: "ci",
        expires: "90 days",
        cidr_whitelist: [],
      }),
    );
    // Closed (the dropdown unmounts) and reopened.
    fireEvent.click(open());
    fireEvent.click(open());
    expect(await screen.findByLabelText(/^Name/)).toHaveValue("ci");
    expect(screen.getByText("New Api Key")).toBeInTheDocument();

    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    expect(await screen.findByDisplayValue("S_b_S")).toBeInTheDocument();
    // Created: the draft is done with.
    expect(localStorage.getItem(DRAFT_KEY)).toBeNull();
  });

  it("clears the draft on its button", async () => {
    fireEvent.change(await openForm(), { target: { value: "ci" } });
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).not.toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Clear draft" }));
    expect(screen.getByLabelText(/^Name/)).toHaveValue("");
    expect(localStorage.getItem(DRAFT_KEY)).toBeNull();
  });

  it("falls back from a restored expiry preset the form no longer offers", async () => {
    // Taken as it stands, an unknown preset would mean `Never`.
    localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({ name: "ci", expires: "2 weeks", cidr_whitelist: [] }),
    );
    await openForm();
    expect(screen.getByRole("combobox", { name: "Expires" })).toHaveValue(
      "90 days",
    );
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.manage).toHaveBeenCalled());
    const [, params] = mocks.manage.mock.calls[0] as [
      string,
      { expires: number },
    ];
    expect(params.expires).toBeGreaterThan(Date.now() + 89 * 24 * 3600 * 1000);
  });

  it("keeps the expiry when its selected option is picked again", async () => {
    // A blanked expiry would have meant `Never` (0).
    await openForm();
    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: "ci" },
    });
    const expires = screen.getByRole("combobox", { name: "Expires" });
    fireEvent.click(expires);
    fireEvent.click(await screen.findByRole("option", { name: "90 days" }));
    expect(expires).toHaveValue("90 days");
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.manage).toHaveBeenCalled());
    const [, params] = mocks.manage.mock.calls[0] as [
      string,
      { expires: number },
    ];
    expect(params.expires).toBeGreaterThan(Date.now() + 89 * 24 * 3600 * 1000);
  });
});
