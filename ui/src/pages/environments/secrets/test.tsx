import { installDomShims, renderApp } from "@/test/render";
import {
  act,
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SecretsTable from "./index";
import { Types } from "cicada_client";

const {
  SecretList,
  SecretRead,
  SecretCreate,
  SecretUpdate,
  SecretDelete,
  MappingList,
} = Types.Capability;

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      write: mocks.write,
      getUser: async () => ({ id: "user", admin: false }),
    }),
  };
});
// The create form and the env file modal have their own reads.
vi.mock("@/create/secret", () => ({
  default: () => <button>Create Secret</button>,
}));
vi.mock("@/components/env-file-modal", () => ({ default: () => null }));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListSecrets":
        return { secrets: [], unread_mappings: [] };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

describe("SecretsTable", () => {
  it("offers no create on an environment the user can only read", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretRead]}
      />,
    );
    await screen.findByPlaceholderText(/search/i);
    expect(
      screen.queryByRole("button", { name: "Create Secret" }),
    ).not.toBeInTheDocument();
  });

  it("offers it with secret:create", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretCreate]}
      />,
    );
    expect(
      await screen.findByRole("button", { name: "Create Secret" }),
    ).toBeInTheDocument();
  });

  /** An update without a create: no create, though the values change. */
  it("offers no create with secret:update alone", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretRead, SecretUpdate, SecretDelete]}
      />,
    );
    await screen.findByPlaceholderText(/search/i);
    expect(
      screen.queryByRole("button", { name: "Create Secret" }),
    ).not.toBeInTheDocument();
  });

  it("takes the capabilities from the page, not from every environment", async () => {
    serve();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretCreate]}
      />,
    );
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ListSecrets", expect.anything()),
    );
    await act(async () => {});
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEnvironments",
      expect.anything(),
    );
  });

  /** A write-only client reads no value: the row's key, looked up in
   * the listing, tells it the key awaits initialization (Core would
   * refuse a new value). */
  it("tells a write-only client that the row's key awaits initialization", async () => {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "ListSecrets":
          return {
            secrets: [
              {
                id: "s1",
                name: "DB_URL",
                environment: "env-1",
                environment_name: "app",
                description: "",
                encryption_key: "k1",
                encryption_key_name: "mem-key",
                created_at: "2026-11-13T10:00:00Z",
                updated_at: "2026-11-13T10:00:00Z",
              },
            ],
            unread_mappings: [],
          };
        case "GetMyAccess":
          return {
            admin: false,
            grants: [{ capability: "encryption_key:list", all: true, ids: [] }],
          };
        case "ListEncryptionKeys":
          return [
            {
              id: "k1",
              name: "mem-key",
              kind: Types.EncryptionKeyKind.Memory,
              initialized: false,
            },
          ];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, SecretUpdate]}
      />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Set value" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      await within(dialog).findByText(/missing encryption key/),
    ).toBeInTheDocument();
    expect(within(dialog).queryByRole("textbox")).not.toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith("GetSecret", expect.anything());
  });
});

/** A stored secret of `env-1`, as ListSecrets lists it. */
function stored(id: string, name: string) {
  return {
    id,
    name,
    environment: "env-1",
    environment_name: "app",
    description: "",
    encryption_key: "k1",
    encryption_key_name: "app-key",
    created_at: "2026-11-13T10:00:00Z",
    updated_at: "2026-11-13T10:00:00Z",
  };
}

/** A name mapping `m1` ("vault-app") serves `env-1`: no id, no
 * description or key, the mapping's timestamps. */
function mapped(name: string) {
  return {
    id: "",
    name,
    environment: "env-1",
    environment_name: "app",
    description: "",
    created_at: "2026-11-12T10:00:00Z",
    updated_at: "2026-11-12T10:00:00Z",
    mapped: true,
    mapping: "m1",
    mapping_name: "vault-app",
  };
}

/** The page as Core orders it (by name, the mapped names among the
 * stored ones), and a mapping it could not read. */
const LISTING = {
  secrets: [stored("s1", "API_KEY"), mapped("DB_URL"), stored("s2", "TOKEN")],
  unread_mappings: [
    {
      mapping: "m2",
      mapping_name: "aws-app",
      environment: "env-1",
      environment_name: "app",
      status: 503,
      error: "Secret mapping 'aws-app' failed to enumerate: unreachable",
    },
  ],
};

function serveListing(listing: unknown = LISTING) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListSecrets":
        return listing;
      case "GetMyAccess":
        return { admin: false, grants: [] };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The table row holding `text`. */
const rowOf = (text: string) => screen.getByText(text).closest("tr")!;

const EVERY = [SecretList, SecretRead, SecretUpdate, SecretDelete];

describe("SecretsTable mapped names", () => {
  it("lists the rows as Core orders them, a mapped name read only", async () => {
    serveListing();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[...EVERY, MappingList]}
      />,
    );
    await screen.findByText("DB_URL");
    // Core's order: no client side sort of the page.
    const names = screen
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.textContent ?? "");
    expect(names[0]).toContain("API_KEY");
    expect(names[1]).toContain("DB_URL");
    expect(names[2]).toContain("TOKEN");

    const row = rowOf("DB_URL");
    // The badge names the mapping, a link to it.
    expect(
      within(row).getByRole("link", { name: "vault-app" }),
    ).toHaveAttribute("href", "/secret-mappings/m1");
    // No secret page, no value, description or selection.
    expect(
      within(row).queryByRole("link", { name: "DB_URL" }),
    ).not.toBeInTheDocument();
    expect(
      within(row).queryByRole("button", { name: /Edit|View|Set value/ }),
    ).not.toBeInTheDocument();
    expect(
      within(row).queryByRole("button", { name: /description/i }),
    ).not.toBeInTheDocument();
    expect(
      within(row).getByRole("checkbox", { name: "Select row" }),
    ).toBeDisabled();

    // A stored row keeps its actions.
    const apiKey = rowOf("API_KEY");
    expect(
      within(apiKey).getByRole("link", { name: "API_KEY" }),
    ).toHaveAttribute("href", "/secrets/s1");
    expect(
      within(apiKey).getByRole("button", { name: "Edit" }),
    ).toBeInTheDocument();
    expect(
      within(apiKey).getByRole("checkbox", { name: "Select row" }),
    ).toBeEnabled();
  });

  it("names the mapping without a link where the client cannot open it", async () => {
    serveListing();
    renderApp(<SecretsTable environment="env-1" capabilities={EVERY} />);
    await screen.findByText("DB_URL");
    const row = rowOf("DB_URL");
    expect(within(row).getByText("vault-app")).toBeInTheDocument();
    expect(
      within(row).queryByRole("link", { name: "vault-app" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "aws-app" }),
    ).not.toBeInTheDocument();
  });

  /** A mapped name has an empty id: it never reaches a request. */
  it("deletes the stored rows alone, all rows selected", async () => {
    serveListing();
    mocks.write.mockResolvedValue([{ id: "s1" }, { id: "s2" }]);
    renderApp(<SecretsTable environment="env-1" capabilities={EVERY} />);
    await screen.findByText("DB_URL");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete Secrets" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByText("DB_URL")).not.toBeInTheDocument();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Delete Secrets" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteSecrets", {
        ids: ["s1", "s2"],
      }),
    );
  });

  it("says which mapping could not be read", async () => {
    serveListing();
    renderApp(
      <SecretsTable
        environment="env-1"
        capabilities={[SecretList, MappingList]}
      />,
    );
    const sentence = await screen.findByText(/could not be read/);
    expect(sentence).toHaveTextContent("Mapping aws-app could not be read.");
    expect(
      within(sentence).getByRole("link", { name: "aws-app" }),
    ).toHaveAttribute("href", "/secret-mappings/m2");
    // Every mapping read: nothing said.
    cleanup();
    serveListing({ ...LISTING, unread_mappings: [] });
    renderApp(<SecretsTable environment="env-1" capabilities={[SecretList]} />);
    await screen.findByText("DB_URL");
    expect(screen.queryByText(/could not be read/)).not.toBeInTheDocument();
  });

  /** The listing includes the mapped names: no `local_only`. */
  it("asks Core for the mapped names too", async () => {
    serveListing();
    renderApp(<SecretsTable environment="env-1" capabilities={[SecretList]} />);
    await screen.findByText("DB_URL");
    const [, params] = mocks.read.mock.calls.find(
      ([type]) => type === "ListSecrets",
    )!;
    expect(params).toMatchObject({ environments: ["env-1"] });
    expect(params).not.toHaveProperty("local_only");
  });
});
