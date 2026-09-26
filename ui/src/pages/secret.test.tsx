import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SecretPage from "./secret";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
vi.mock("mogh_auth_client", async () => ({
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
      getUser: async () => ({ id: "admin", admin: true }),
    }),
  };
});
// Monaco needs a real browser: a plain element holding the value.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: ({ value }: { value: string }) => (
    <pre data-testid="editor">{value}</pre>
  ),
}));
// The sections around the header have their own reads and no part
// in these tests.
vi.mock("@/components/checkpoint-table", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/resource-selector", () => ({ default: () => null }));

const SECRET = {
  id: "secret-id",
  name: "DB_URL",
  environment: "prod-id",
  environment_name: "app/prod",
  encryption_key: "k1",
  data: "postgres://db",
};

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetSecret":
        return SECRET;
      case "GetEnvironment":
        return {
          id: "prod-id",
          name: "prod",
          parent: "app-id",
          path: "app/prod",
          write: true,
        };
      case "ListEncryptionKeys":
        return [{ id: "k1", name: "key-one", initialized: true }];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type, params) => {
    if (type !== "UpdateSecret") throw new Error(`unexpected write ${type}`);
    return { ...SECRET, ...(params as object) };
  });
}

/** Renames through the entity header: opens the name input, types
 * `name` and submits it with Enter. */
async function rename(name: string) {
  fireEvent.click(await screen.findByTitle("Rename"));
  const input = screen.getByPlaceholderText("Enter name");
  fireEvent.change(input, { target: { value: name } });
  fireEvent.keyDown(input, { key: "Enter" });
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

describe("SecretPage rename", () => {
  it("applies the secret name rule before renaming", async () => {
    serve();
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });

    // A `:` would split every template reference to the name.
    await rename("db:url");
    await vi.waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Invalid name",
          message: expect.stringContaining("':'"),
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    await rename("DB_URI");
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecret", {
        id: "secret-id",
        name: "DB_URI",
      }),
    );
  });
});
