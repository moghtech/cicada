import { installDomShims, renderApp } from "@/test/render";
import { rowOf } from "@/test/rows";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import ApiTokenTable from "./index";
import ApiKeyTable from "../api-keys";
import SigningKeyTable from "../signing-keys";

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

const HOUR = 60 * 60 * 1000;

/** The live tokens Core holds for the caller, fresh per test. */
let TOKENS: Types.ApiTokenRecord[] = [];

const KEY: Types.ApiKeyRecord = {
  id: "apikey_1",
  name: "deploys",
  key: "K_abc_K",
  user_id: "me",
  enabled: true,
  cidr_whitelist: [],
  created_at: "2026-10-01T10:00:00Z",
  updated_at: "2026-10-01T10:00:00Z",
} as unknown as Types.ApiKeyRecord;

/** The signing key that made the token "terraform run". */
const SIGNING_KEY: Types.SigningKeyRecord = {
  id: "sigkey_1",
  user: "me",
  name: "laptop",
  public_key: "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
  enabled: true,
  cidr_whitelist: [],
  created_at: "2026-09-25T10:00:00Z",
  updated_at: "2026-09-25T10:00:00Z",
};
/** The signing keys Core holds for the caller, fresh per test. */
let SIGNING_KEYS: Types.SigningKeyRecord[] = [];

function serve() {
  TOKENS = [
    {
      id: "apitoken_1",
      api_key: "apikey_1",
      key_name: "deploys",
      name: "nightly backup",
      expires_at: new Date(Date.now() + 1.5 * HOUR).toISOString(),
      max_expires_at: new Date(Date.now() + 24 * HOUR).toISOString(),
      created_at: "2026-10-07T10:00:00Z",
      updated_at: "2026-10-07T10:00:00Z",
    },
    {
      id: "apitoken_2",
      api_key: "apikey_1",
      key_name: "deploys",
      name: "",
      expires_at: new Date(Date.now() + 2.5 * HOUR).toISOString(),
      max_expires_at: new Date(Date.now() + 24 * HOUR).toISOString(),
      created_at: "2026-10-07T11:00:00Z",
      updated_at: "2026-10-07T11:00:00Z",
    },
    {
      id: "apitoken_3",
      signing_key: SIGNING_KEY.id,
      key_name: SIGNING_KEY.name,
      name: "terraform run",
      expires_at: new Date(Date.now() + 0.25 * HOUR).toISOString(),
      max_expires_at: new Date(Date.now() + 24 * HOUR).toISOString(),
      created_at: "2026-10-07T12:00:00Z",
      updated_at: "2026-10-07T12:00:00Z",
    },
  ];
  SIGNING_KEYS = [SIGNING_KEY];
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "ListApiTokens":
        return TOKENS;
      case "ListApiKeys":
        return [KEY];
      case "ListSigningKeys":
        return SIGNING_KEYS;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type, params) => {
    const { id, name } = params as { id: string; name?: string };
    switch (type) {
      case "RevokeApiToken":
        TOKENS = TOKENS.filter((token) => token.id !== id);
        return {};
      case "UpdateApiKey": {
        // Core renames the key under its tokens too.
        if (name) {
          TOKENS = TOKENS.map((token) =>
            token.api_key === KEY.id ? { ...token, key_name: name } : token,
          );
        }
        return { ...KEY, ...(params as object) };
      }
      case "BatchDeleteApiKeys":
        // Core deletes the key's tokens with it (cascade).
        TOKENS = TOKENS.filter((token) => token.api_key !== KEY.id);
        return [KEY];
      case "UpdateSigningKey": {
        if (name) {
          SIGNING_KEYS = SIGNING_KEYS.map((key) => ({ ...key, name }));
          TOKENS = TOKENS.map((token) =>
            token.signing_key === SIGNING_KEY.id
              ? { ...token, key_name: name }
              : token,
          );
        }
        return { ...SIGNING_KEY, ...(params as object) };
      }
      case "BatchDeleteSigningKeys":
        SIGNING_KEYS = [];
        TOKENS = TOKENS.filter((token) => token.signing_key !== SIGNING_KEY.id);
        return [SIGNING_KEY];
      default:
        throw new Error(`unexpected write ${type}`);
    }
  });
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

describe("ApiTokenTable", () => {
  it("lists the caller's live tokens with their keys", async () => {
    serve();
    renderApp(<ApiTokenTable />);
    const row = await rowOf("nightly backup");
    expect(within(row).getByText("deploys")).toBeInTheDocument();
    expect(within(row).getByText("API key")).toBeInTheDocument();
    expect(within(row).getByText("1 hour")).toBeInTheDocument();
    // A token that a signing key made.
    const signed = await rowOf("terraform run");
    expect(within(signed).getByText("laptop")).toBeInTheDocument();
    expect(within(signed).getByText("Signing key")).toBeInTheDocument();
    // A token minted without a name.
    expect(screen.getByText("No name")).toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledWith("ListApiTokens", {
      limit: 30,
      page: 0,
      terms: [],
    });
  });

  it("revokes a token by id, after confirming", async () => {
    serve();
    renderApp(<ApiTokenTable />);
    const row = await rowOf("nightly backup");
    fireEvent.click(within(row).getByRole("button", { name: "Revoke" }));
    expect(mocks.write).not.toHaveBeenCalled();
    fireEvent.click(
      await screen.findByRole("button", { name: "Revoke Api Token" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RevokeApiToken", {
        id: "apitoken_1",
      }),
    );
    // The listing refreshes without it.
    await waitFor(() =>
      expect(screen.queryByText("nightly backup")).not.toBeInTheDocument(),
    );
    expect(screen.getByText("No name")).toBeInTheDocument();
  });
});

describe("ApiKeyTable", () => {
  it("renames a key", async () => {
    serve();
    renderApp(<ApiKeyTable />);
    fireEvent.click(await screen.findByRole("button", { name: "deploys" }));
    const input = await screen.findByRole("textbox", { name: "Name" });
    fireEvent.change(input, { target: { value: "ci deploys" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateApiKey", {
        id: KEY.id,
        name: "ci deploys",
      }),
    );
  });
});

describe("ApiKeyTable beside ApiTokenTable (the profile page)", () => {
  it("refreshes the tokens after a key rename", async () => {
    serve();
    renderApp(
      <>
        <ApiKeyTable />
        <ApiTokenTable />
      </>,
    );
    await screen.findByText("nightly backup");
    fireEvent.click(await screen.findByRole("button", { name: "deploys" }));
    const input = await screen.findByRole("textbox", { name: "Name" });
    fireEvent.change(input, { target: { value: "ci deploys" } });
    fireEvent.keyDown(input, { key: "Enter" });
    // Both tokens now name the renamed key.
    await waitFor(() =>
      expect(screen.getAllByText("ci deploys").length).toBeGreaterThanOrEqual(
        2,
      ),
    );
  });

  it("drops the deleted key's tokens", async () => {
    serve();
    renderApp(
      <>
        <ApiKeyTable />
        <ApiTokenTable />
      </>,
    );
    await screen.findByText("nightly backup");
    const keyRow = screen
      .getByRole("button", { name: "deploys" })
      .closest("tr")!;
    fireEvent.click(
      within(keyRow).getByRole("checkbox", { name: "Select row" }),
    );
    // mogh_ui's key table: the selection's count on its buttons.
    fireEvent.click(screen.getByRole("button", { name: "Delete (1)" }));
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Delete (1)",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteApiKeys", {
        ids: [KEY.id],
      }),
    );
    await waitFor(() =>
      expect(screen.queryByText("nightly backup")).not.toBeInTheDocument(),
    );
    // The token of the signing key stays.
    expect(screen.getByText("terraform run")).toBeInTheDocument();
  });
});

describe("SigningKeyTable beside ApiTokenTable (the profile page)", () => {
  it("refreshes the tokens after a key rename", async () => {
    serve();
    renderApp(
      <>
        <SigningKeyTable />
        <ApiTokenTable />
      </>,
    );
    await screen.findByText("terraform run");
    fireEvent.click(await screen.findByRole("button", { name: "laptop" }));
    const input = await screen.findByRole("textbox", { name: "Name" });
    fireEvent.change(input, { target: { value: "laptop 2" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSigningKey", {
        id: SIGNING_KEY.id,
        name: "laptop 2",
      }),
    );
    // The token names the renamed key.
    await waitFor(async () =>
      expect(
        within(await rowOf("terraform run")).getByText("laptop 2"),
      ).toBeInTheDocument(),
    );
  });

  it("drops the deleted key's tokens", async () => {
    serve();
    renderApp(
      <>
        <SigningKeyTable />
        <ApiTokenTable />
      </>,
    );
    await screen.findByText("terraform run");
    const keyRow = screen
      .getByRole("button", { name: "laptop" })
      .closest("tr")!;
    fireEvent.click(
      within(keyRow).getByRole("checkbox", { name: "Select row" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Delete (1)" }));
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Delete (1)",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteSigningKeys", {
        ids: [SIGNING_KEY.id],
      }),
    );
    await waitFor(() =>
      expect(screen.queryByText("terraform run")).not.toBeInTheDocument(),
    );
    // The tokens of the api key stay.
    expect(screen.getByText("nightly backup")).toBeInTheDocument();
  });
});
