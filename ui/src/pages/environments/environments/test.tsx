import { installDomShims, renderApp } from "@/test/render";
import { rowOf } from "@/test/rows";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EnvironmentsPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  show: vi.fn(),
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
      getUser: async () => ({ id: "user", admin: mocks.admin }),
    }),
  };
});
vi.mock("@mantine/notifications", () => ({
  notifications: { show: mocks.show },
}));
// The create form has its own reads: a button stands in for it.
vi.mock("@/create/environment", () => ({
  default: () => <button>Create Environment</button>,
}));
vi.mock("@/components/resource-link", () => ({
  default: () => null,
  EnvironmentLink: ({ path }: { path: string }) => <span>{path}</span>,
}));

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  mocks.admin = false;
});

describe("EnvironmentsPage", () => {
  it.each([
    ["Name", Types.EnvironmentSortBy.Name],
    ["Updated At", Types.EnvironmentSortBy.UpdatedAt],
  ])("sorts by %s through the server", async (title, sortBy) => {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "ListEnvironments":
          return [
            {
              id: "env-1",
              name: "app",
              path: "app",
              capabilities: ["secret:read", "secret:update"],
              created_at: "2026-09-23T10:00:00Z",
              updated_at: "2026-09-23T10:00:00Z",
            },
          ];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<EnvironmentsPage />);
    await screen.findByText("app");
    fireEvent.click(screen.getByRole("button", { name: title }));
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "ListEnvironments",
        expect.objectContaining({ sort_by: sortBy }),
      ),
    );
  });
});

describe("EnvironmentsPage access", () => {
  /** The client's capabilities on each environment's secrets: write
   * does not imply read. */
  it("shows the access the capabilities give over the secrets", async () => {
    const env = (id: string, capabilities: string[]) => ({
      id,
      name: id,
      path: id,
      capabilities,
      created_at: "2026-09-23T10:00:00Z",
      updated_at: "2026-09-23T10:00:00Z",
    });
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "ListEnvironments":
          return [
            env("both", ["secret:list", "secret:read", "secret:create"]),
            env("reads", ["secret:list", "secret:read"]),
            env("drops", ["secret:list", "secret:create"]),
            env("names", ["secret:list"]),
            // An environment shows to any capability on it: this one
            // holds no secret capability.
            env("settings", ["environment:list", "environment:update"]),
          ];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<EnvironmentsPage />);
    const access = async (name: string) => {
      const row = await rowOf(name);
      return row.textContent;
    };
    expect(await access("both")).toContain("Read / Write");
    expect(await access("reads")).toMatch(/Read(?! \/)/);
    expect(await access("drops")).toContain("Write only");
    expect(await access("names")).toContain("List");
    expect(await access("settings")).toContain("None");
    expect(await access("settings")).not.toContain("List");
  });
});

describe("EnvironmentsPage archive", () => {
  it("says the selected environments moved to the Archive", async () => {
    mocks.admin = true;
    const env = {
      id: "env-1",
      name: "app",
      path: "app",
      // An admin holds every capability.
      capabilities: Object.values(Types.Capability),
      created_at: "2026-09-23T10:00:00Z",
      updated_at: "2026-09-23T10:00:00Z",
    };
    mocks.read.mockImplementation(async (type) =>
      type === "GetCoreInfo" ? { title: "Cicada" } : [env],
    );
    mocks.write.mockResolvedValue([env]);
    renderApp(<EnvironmentsPage />);
    fireEvent.click(
      (await screen.findAllByRole("checkbox", { name: "Select row" }))[0],
    );
    fireEvent.click(screen.getByRole("button", { name: "Delete Environment" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByText(/^The environments move to the Archive/),
    ).toBeInTheDocument();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Delete Environment" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteEnvironments", {
        ids: ["env-1"],
      }),
    );
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Moved 1 environment to the Archive.",
        }),
      ),
    );
  });
});

describe("EnvironmentsPage capabilities", () => {
  const env = (id: string, capabilities: string[]) => ({
    id,
    name: id,
    path: id,
    capabilities,
    created_at: "2026-09-23T10:00:00Z",
    updated_at: "2026-09-23T10:00:00Z",
  });

  /** A member holding the global `grants`, over two environments:
   * archivable or not. */
  function serve(grants: string[]) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return {
            admin: false,
            grants: grants.map((capability) => ({
              capability,
              all: true,
              ids: [],
            })),
          };
        case "ListEnvironments":
          return [
            env("dev", ["secret:read", "environment:delete"]),
            env("prod", ["secret:read"]),
          ];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
  }

  it("leaves the create to environment:create", async () => {
    serve([]);
    renderApp(<EnvironmentsPage />);
    await screen.findByText("dev");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(
      screen.queryByRole("button", { name: "Create Environment" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Delete Environment" }),
    ).not.toBeInTheDocument();
  });

  it("offers the create with environment:create, the delete of the archivable rows with environment:delete", async () => {
    serve(["environment:create", "environment:delete"]);
    renderApp(<EnvironmentsPage />);
    expect(
      await screen.findByRole("button", { name: "Create Environment" }),
    ).toBeInTheDocument();
    const select = (name: string) =>
      within(screen.getByText(name).closest("tr")!).getByRole("checkbox", {
        name: "Select row",
      });
    expect(select("dev")).toBeEnabled();
    expect(select("prod")).toBeDisabled();
    fireEvent.click(select("dev"));
    expect(
      await screen.findByRole("button", { name: "Delete Environment" }),
    ).toBeInTheDocument();
  });
});
