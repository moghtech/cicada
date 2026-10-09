import { installDomShims, renderApp } from "@/test/render";
import { CREDENTIAL_ID_REENTRY_ERROR } from "@/lib/cicada";
import { ENDPOINT_REENTRY_ERROR } from "@/lib/endpoint-reentry";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import FilesystemProviderPage from "./filesystem-provider";
import SecretProviderPage from "./secret-provider";

/** The endpoint re-entry rule on the secret and filesystem provider
 * pages, and their drafts staying with their provider (the key
 * provider page has its own tests). */

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  superAdmin: { value: false },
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
      getUser: async () => ({
        id: "admin",
        admin: true,
        super_admin: mocks.superAdmin.value,
      }),
    }),
  };
});
// The sections around the config have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/resource-selector", () => ({ default: () => null }));
vi.mock("@/pages/environments/mappings", () => ({ default: () => null }));
vi.mock("@/pages/filesystems/filesystems", () => ({
  FilesystemsTable: () => null,
}));

const TIMESTAMPS = {
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
};

/** A Barbican secret provider holding an inline credential. */
const BARBICAN = {
  id: "sp1",
  name: "barbican",
  kind: Types.SecretProviderKind.Barbican,
  endpoint: "https://keymanager.test",
  auth_endpoint: "https://keystone.test",
  credential_id: "app-cred",
  credential_set: true,
  encryption_key: "k1",
  ...TIMESTAMPS,
} as Types.SecretProviderRecord;

/** A filesystem provider holding an inline token. */
const GIT = {
  id: "fp1",
  name: "github",
  kind: "Git",
  endpoint: "https://github.test",
  poll_interval_secs: 300,
  credential_set: true,
  encryption_key: "k1",
  ...TIMESTAMPS,
} as unknown as Types.FilesystemProviderRecord;

function serve(record: object) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetSecretProvider":
      case "GetFilesystemProvider":
        return record;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockResolvedValue(record);
}

/** An input of the config by its value, once the user is in (the
 * config enables for admins). */
async function input(value: string) {
  const found = (await screen.findByDisplayValue(value)) as HTMLInputElement;
  await waitFor(() => expect(found).toBeEnabled());
  return found;
}

/** Save the config: its Save button, then the confirm dialog's. */
async function save() {
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.superAdmin.value = false;
});

describe("SecretProviderPage endpoint changes", () => {
  const renderPage = () =>
    renderApp(<SecretProviderPage />, {
      path: "/secret-providers/:secretProvider",
      at: "/secret-providers/sp1",
    });

  it("asks for the credential again for a new Keystone auth endpoint", async () => {
    serve(BARBICAN);
    renderPage();
    fireEvent.change(await input("https://keystone.test"), {
      target: { value: "https://keystone.other" },
    });
    expect(
      await screen.findByText(/enter the Application Credential Secret again/),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: ENDPOINT_REENTRY_ERROR,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    fireEvent.change(
      screen.getByPlaceholderText("The Keystone application credential secret"),
      { target: { value: "new-secret" } },
    );
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretProvider", {
        id: "sp1",
        auth_endpoint: "https://keystone.other",
        credential: "new-secret",
        encryption_key: undefined,
      }),
    );
  });

  it("does not ask when the endpoint only gains whitespace", async () => {
    serve(BARBICAN);
    renderPage();
    fireEvent.change(await input("https://keymanager.test"), {
      target: { value: "https://keymanager.test " },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretProvider", {
        id: "sp1",
        endpoint: "https://keymanager.test ",
      }),
    );
    expect(
      screen.queryByText("Enter the credential again"),
    ).not.toBeInTheDocument();
  });
});

describe("FilesystemProviderPage endpoint changes", () => {
  const renderPage = () =>
    renderApp(<FilesystemProviderPage />, {
      path: "/filesystem-providers/:filesystemProvider",
      at: "/filesystem-providers/fp1",
    });

  it("asks for the token again for a new endpoint", async () => {
    serve(GIT);
    renderPage();
    fireEvent.change(await input("https://github.test"), {
      target: { value: "https://git.other" },
    });
    expect(
      await screen.findByText(/enter the https token again below/),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: ENDPOINT_REENTRY_ERROR,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("clears the credential in the same request as the new endpoint", async () => {
    serve(GIT);
    renderPage();
    fireEvent.change(await input("https://github.test"), {
      target: { value: "https://git.other" },
    });
    const label = await screen.findByText("Clear Credential");
    let toggle: HTMLInputElement | null = null;
    let node: HTMLElement | null = label;
    while (node && !toggle) {
      toggle = node.querySelector("input[type='checkbox']");
      node = node.parentElement;
    }
    fireEvent.click(toggle!);
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    // One request: a failed endpoint change leaves the token stored.
    expect(mocks.write.mock.calls).toEqual([
      [
        "UpdateFilesystemProvider",
        {
          id: "fp1",
          endpoint: "https://git.other",
          clear_credential: true,
        },
      ],
    ]);
  });

  it("lets a provider for public repositories move freely", async () => {
    const bare = { ...GIT, credential_set: false, encryption_key: undefined };
    serve(bare);
    renderPage();
    fireEvent.change(await input("https://github.test"), {
      target: { value: "https://git.other" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateFilesystemProvider", {
        id: "fp1",
        endpoint: "https://git.other",
      }),
    );
  });
});

/** A Cicada secret provider in api key mode, holding its secret
 * inline. */
const CICADA_SECRETS = {
  id: "sp2",
  name: "remote",
  kind: Types.SecretProviderKind.Cicada,
  endpoint: "https://cicada.test",
  credential_id: "K_a_K",
  credential_set: true,
  encryption_key: "k1",
  cache_ttl_secs: 120,
  ...TIMESTAMPS,
} as Types.SecretProviderRecord;

/** A Cicada filesystem provider in signing key mode. */
const CICADA_FILES = {
  id: "fp2",
  name: "remote",
  kind: Types.FilesystemProviderKind.Cicada,
  endpoint: "https://cicada.test",
  poll_interval_secs: 300,
  credential_set: true,
  encryption_key: "k1",
  ...TIMESTAMPS,
} as unknown as Types.FilesystemProviderRecord;

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

/** A select's input, by the value it shows (its hidden input holds
 * the value too). */
const select = async (value: string) => {
  const inputs = await screen.findAllByDisplayValue(value);
  return inputs.find((input) => input.getAttribute("type") !== "hidden")!;
};

describe("Cicada provider pages", () => {
  it("asks for the credential again for an auth mode switch", async () => {
    serve(CICADA_SECRETS);
    renderApp(<SecretProviderPage />, {
      path: "/secret-providers/:secretProvider",
      at: "/secret-providers/sp2",
    });
    expect(await screen.findByText("API Key K_a_K")).toBeInTheDocument();
    const auth = await select("API Key");
    await waitFor(() => expect(auth).toBeEnabled());
    fireEvent.click(auth);
    fireEvent.click(await screen.findByRole("option", { name: "Signing Key" }));
    expect(
      await screen.findByText(/The API key or the auth mode is changing/),
    ).toBeInTheDocument();
    // The api key input hides in signing key mode.
    expect(screen.queryByDisplayValue("K_a_K")).not.toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: CREDENTIAL_ID_REENTRY_ERROR,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    fireEvent.change(
      screen.getByPlaceholderText("MC4CAQAw… or -----BEGIN PRIVATE KEY-----"),
      { target: { value: SIGNING_KEY } },
    );
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretProvider", {
        id: "sp2",
        credential_id: "",
        credential: SIGNING_KEY,
        encryption_key: undefined,
      }),
    );
  });

  it("never clears a Cicada filesystem provider's credential", async () => {
    serve(CICADA_FILES);
    renderApp(<FilesystemProviderPage />, {
      path: "/filesystem-providers/:filesystemProvider",
      at: "/filesystem-providers/fp2",
    });
    await input("https://cicada.test");
    // The details' Auth row (and the Auth select's value).
    expect(screen.getAllByText("Signing Key").length).toBeGreaterThan(0);
    expect(
      screen.getByRole("button", { name: "Test Connection" }),
    ).toBeVisible();
    expect(screen.queryByText("Clear Credential")).not.toBeInTheDocument();
    expect(
      screen.queryByText("None (public repositories)"),
    ).not.toBeInTheDocument();
  });

  it("warns of a Cicada filesystem provider's plain http endpoint", async () => {
    serve(CICADA_FILES);
    renderApp(<FilesystemProviderPage />, {
      path: "/filesystem-providers/:filesystemProvider",
      at: "/filesystem-providers/fp2",
    });
    const endpoint = await input("https://cicada.test");
    expect(screen.queryByText("Unencrypted endpoint")).not.toBeInTheDocument();
    fireEvent.change(endpoint, { target: { value: "http://cicada.test" } });
    expect(
      await screen.findByText(
        /Plain http: the file contents travel unencrypted/,
      ),
    ).toBeInTheDocument();
    // Signing key auth: nothing reusable travels.
    expect(screen.queryByText(/the API secret/)).not.toBeInTheDocument();
  });
});

describe("Provider pages switching providers", () => {
  /** Serves the records by id, as Core does. */
  function serveAll(records: { id: string }[]) {
    mocks.read.mockImplementation(async (type, params) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetSecretProvider":
        case "GetFilesystemProvider":
          return records.find(
            (record) => record.id === (params as { id: string }).id,
          );
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
  }

  it("starts the next secret provider from its own record", async () => {
    const other = {
      ...BARBICAN,
      id: "sp3",
      name: "barbican-two",
      endpoint: "https://keymanager.two",
    };
    serveAll([BARBICAN, other]);
    const { navigate } = renderApp(<SecretProviderPage />, {
      path: "/secret-providers/:secretProvider",
      at: "/secret-providers/sp1",
    });
    fireEvent.change(await input("https://keymanager.test"), {
      target: { value: "https://keymanager.typed" },
    });
    fireEvent.change(
      screen.getByPlaceholderText("The Keystone application credential secret"),
      { target: { value: "typed-secret" } },
    );

    await navigate("/secret-providers/sp3");
    await input("https://keymanager.two");
    expect(
      screen.getByPlaceholderText("The Keystone application credential secret"),
    ).toHaveValue("");
    expect(
      screen.queryByDisplayValue("https://keymanager.typed"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/enter the Application Credential Secret again/),
    ).not.toBeInTheDocument();
  });

  it("starts the next filesystem provider from its own record", async () => {
    const other = {
      ...GIT,
      id: "fp3",
      name: "gitea",
      endpoint: "https://git.two",
    } as Types.FilesystemProviderRecord;
    serveAll([GIT, other]);
    const { navigate } = renderApp(<FilesystemProviderPage />, {
      path: "/filesystem-providers/:filesystemProvider",
      at: "/filesystem-providers/fp1",
    });
    fireEvent.change(await input("https://github.test"), {
      target: { value: "https://git.typed" },
    });
    expect(
      await screen.findByText(/enter the https token again below/),
    ).toBeInTheDocument();

    await navigate("/filesystem-providers/fp3");
    await input("https://git.two");
    expect(
      screen.queryByDisplayValue("https://git.typed"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/enter the https token again below/),
    ).not.toBeInTheDocument();
  });
});
