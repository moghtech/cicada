import { installDomShims, renderApp } from "@/test/render";
import { unloadPrevented } from "@/test/unload";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SecretMappingPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** What the member holds (`GetMyAccess`). */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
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
      getUser: async () => ({ id: "user", admin: false }),
    }),
  };
});
// The sections and links around the config have their own reads and
// no part in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/resource-link", () => ({
  default: ({ id }: { id: string }) => <span>{id}</span>,
  EnvironmentLink: ({ id }: { id: string }) => <span>{id}</span>,
}));
// A selector is a button named by its type, picking OTHER_ENVIRONMENT.
vi.mock("@/components/resource-selector", () => ({
  default: ({
    type,
    disabled,
    onSelect,
  }: {
    type: string;
    disabled?: boolean;
    onSelect: (id: string) => void;
  }) => (
    <button disabled={disabled} onClick={() => onSelect(OTHER_ENVIRONMENT)}>
      {type}
    </button>
  ),
}));

const OTHER_ENVIRONMENT = "env-other";

/** A Vault mapping of app/prod. */
const MAPPING = {
  id: "map-1",
  name: "vault-prod",
  environment: "env-prod",
  environment_name: "app/prod",
  provider: "prov-vault",
  position: 0,
  mode: Types.SecretMappingMode.Path,
  path: "app/db",
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as unknown as Types.SecretMappingRecord;

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      case "GetSecretMapping":
        return MAPPING;
      case "GetProvider":
        return {
          id: "prov-vault",
          name: "vault",
          kind: Types.ProviderKind.Vault,
          kv_mount: "secret",
        };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type, params) => {
    if (type !== "UpdateSecretMapping") {
      throw new Error(`unexpected write ${type}`);
    }
    return { ...MAPPING, ...(params as object) };
  });
}

/** A member holding `capability` on the entities `ids`. */
const grant = (capability: string, ...ids: string[]) => ({
  capability,
  all: false,
  ids,
});

const renderPage = () =>
  renderApp(<SecretMappingPage />, {
    path: "/secret-mappings/:secretMapping",
    at: "/secret-mappings/map-1",
  });

/** The page, once the member's access is in. */
async function loaded() {
  await screen.findAllByText("vault-prod");
  await waitFor(() =>
    expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
  );
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.grants = [];
});

describe("SecretMappingPage capabilities", () => {
  /** A mapping's name is a label: renaming it is an update. */
  it("offers the fields and the rename with mapping:update, not the move", async () => {
    mocks.grants = [
      grant("mapping:update", "env-prod"),
      grant("provider:attach", "prov-vault"),
    ];
    serve();
    renderPage();
    await loaded();
    expect(
      await screen.findByRole("textbox", { name: "Position" }),
    ).toBeEnabled();
    expect(screen.getByRole("button", { name: "Provider" })).toBeEnabled();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    // Moving it to another environment takes mapping:move.
    expect(screen.getByRole("button", { name: "Environment" })).toBeDisabled();
  });

  it("moves with mapping:move, sending the environment alone", async () => {
    mocks.grants = [
      grant("mapping:move", "env-prod"),
      grant("mapping:create", OTHER_ENVIRONMENT),
      grant("provider:attach", "prov-vault"),
    ];
    serve();
    renderPage();
    await loaded();
    const environment = await screen.findByRole("button", {
      name: "Environment",
    });
    await waitFor(() => expect(environment).toBeEnabled());
    // The other fields, the test and the rename are mapping:update's.
    expect(screen.getByRole("textbox", { name: "Position" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Provider" })).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Test Mapping" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();

    fireEvent.click(environment);
    // The section's actions show twice: for phones, and for the rest.
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecretMapping", {
        id: "map-1",
        environment: OTHER_ENVIRONMENT,
      }),
    );
  });

  /** Where the mapping reads is the provider's content: the mode,
   * the path, the field and a test take provider:attach on it. */
  it("leaves the retargets to provider:attach, the position to mapping:update", async () => {
    mocks.grants = [grant("mapping:update", "env-prod")];
    serve();
    renderPage();
    await loaded();
    expect(
      await screen.findByRole("textbox", { name: "Position" }),
    ).toBeEnabled();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    // The provider picker offers the attachable providers alone.
    expect(screen.getByRole("button", { name: "Provider" })).toBeEnabled();
    expect(screen.getByRole("textbox", { name: /Path/ })).toBeDisabled();
    expect(
      screen.getByRole("textbox", { name: "Field (Optional)" }),
    ).toBeDisabled();
    expect(
      screen.getByText(
        "Changing the mode, the path or the field takes provider:attach on the provider. So does testing the mapping.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Test Mapping" }),
    ).not.toBeInTheDocument();
  });

  it("offers the retargets and the test with provider:attach", async () => {
    mocks.grants = [
      grant("mapping:update", "env-prod"),
      grant("provider:attach", "prov-vault"),
    ];
    serve();
    renderPage();
    await loaded();
    expect(await screen.findByRole("textbox", { name: /Path/ })).toBeEnabled();
    expect(
      screen.getAllByRole("button", { name: "Test Mapping" }).length,
    ).toBeGreaterThan(0);
    expect(
      screen.queryByText(/takes provider:attach on the provider/),
    ).toBeNull();
  });

  /** The moved mapping serves the provider's secrets to the other
   * environment's readers: Core takes provider:attach on it. */
  it("offers no move without provider:attach on the provider", async () => {
    mocks.grants = [
      grant("mapping:move", "env-prod"),
      grant("mapping:create", OTHER_ENVIRONMENT),
    ];
    serve();
    renderPage();
    await loaded();
    expect(await screen.findByText("Position")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Environment" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
  });
});

describe("SecretMappingPage unsaved config", () => {
  /** The config's edit lives only in memory: a reload loses it. */
  it("asks before unloading while the config holds an unsaved edit", async () => {
    mocks.grants = [
      grant("mapping:update", "env-prod"),
      grant("provider:attach", "prov-vault"),
    ];
    serve();
    const { unmount } = renderPage();
    await loaded();
    const path = await screen.findByRole("textbox", { name: /Path/ });
    await waitFor(() => expect(path).toBeEnabled());
    expect(unloadPrevented()).toBe(false);

    fireEvent.change(path, { target: { value: "app/cache" } });
    expect(unloadPrevented()).toBe(true);
    // Back to the record's: nothing to lose.
    fireEvent.change(path, { target: { value: "app/db" } });
    expect(unloadPrevented()).toBe(false);

    fireEvent.change(path, { target: { value: "app/cache" } });
    // The section's actions show twice: for phones, and for the rest.
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateSecretMapping",
        expect.objectContaining({ id: "map-1", path: "app/cache" }),
      ),
    );
    await waitFor(() => expect(unloadPrevented()).toBe(false));

    fireEvent.change(screen.getByRole("textbox", { name: /Path/ }), {
      target: { value: "app/queue" },
    });
    expect(unloadPrevented()).toBe(true);
    unmount();
    expect(unloadPrevented()).toBe(false);
  });
});
