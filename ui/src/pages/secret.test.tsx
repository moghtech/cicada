import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SecretPage from "./secret";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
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
      getUser: async () => ({ id: "admin", admin: mocks.admin }),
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
// The environment selector is a button picking OTHER_ENVIRONMENT.
vi.mock("@/components/resource-selector", () => ({
  default: ({ onSelect }: { onSelect: (id: string) => void }) => (
    <button onClick={() => onSelect(OTHER_ENVIRONMENT)}>Environment</button>
  ),
}));

const OTHER_ENVIRONMENT = "other-id";

const SECRET = {
  id: "secret-id",
  name: "DB_URL",
  environment: "prod-id",
  environment_name: "app/prod",
  encryption_key: "k1",
  data: "postgres://db",
};

/** Another secret in the same environment. */
const OTHER_SECRET = { ...SECRET, id: "other-secret-id", name: "API_KEY" };

function serve(secret: object = SECRET) {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetSecret":
        return (params as { id: string }).id === OTHER_SECRET.id
          ? OTHER_SECRET
          : secret;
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
    if (type === "RestoreSecret") return { ...secret, archived: undefined };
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
  mocks.admin = true;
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

describe("SecretPage move", () => {
  it("does not carry a picked environment to the next secret", async () => {
    serve();
    const { navigate } = renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    fireEvent.click(await screen.findByRole("button", { name: "Environment" }));
    expect(screen.getByRole("button", { name: "Move Secret" })).toBeEnabled();

    // The omni search links straight to the other secret.
    await navigate("/secrets/other-secret-id");
    await screen.findAllByText("API_KEY");
    expect(screen.getByRole("button", { name: "Move Secret" })).toBeDisabled();
  });
});

describe("SecretPage envelope", () => {
  it("rotates the secret's envelope", async () => {
    serve();
    mocks.write.mockImplementation(async (type) => {
      if (type !== "RotateSecretEnvelopeKey") {
        throw new Error(`unexpected write ${type}`);
      }
      return SECRET;
    });
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    fireEvent.click(
      await screen.findByRole("button", { name: "Rotate Envelope" }),
    );
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RotateSecretEnvelopeKey", {
        id: "secret-id",
      }),
    );
  });
});

describe("SecretPage archived", () => {
  it("is view only, offering the restore", async () => {
    serve({ ...SECRET, archived: "2026-10-07T10:00:00Z" });
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    expect(
      await screen.findByText("Archived: restore it first to edit it"),
    ).toBeInTheDocument();
    // The environment is writable: the restore is offered, the edits
    // are not (Core refuses them until the restore).
    const restore = await screen.findByRole("button", { name: "Restore" });
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Move Secret" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).toBeNull();

    fireEvent.click(restore);
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RestoreSecret", {
        id: "secret-id",
      }),
    );
  });
});

const MEMORY_KEY = {
  id: "k1",
  name: "key-one",
  kind: "Memory",
  initialized: false,
};

describe("SecretPage missing key", () => {
  it("tells a member an admin has to initialize the Memory key", async () => {
    mocks.admin = false;
    serve({ ...SECRET, data: undefined });
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetSecret":
          // The key isn't loaded: Core answers without the data.
          return { ...SECRET, data: undefined };
        case "GetEnvironment":
          return { id: "prod-id", name: "prod", path: "app/prod", write: true };
        case "ListEncryptionKeys":
          return [MEMORY_KEY];
        case "GetEncryptionKey":
          return MEMORY_KEY;
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    expect(
      await screen.findByText(/an admin has to initialize it again/),
    ).toBeInTheDocument();
    // Core would refuse the material: nobody else is asked for it.
    expect(
      screen.queryByRole("button", { name: "Initialize Encryption Key" }),
    ).not.toBeInTheDocument();
  });
});
