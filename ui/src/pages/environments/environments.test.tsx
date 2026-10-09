import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EnvironmentsPage from "./environments";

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
              write: true,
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

describe("EnvironmentsPage archive", () => {
  it("says the selected environments moved to the Archive", async () => {
    mocks.admin = true;
    const env = {
      id: "env-1",
      name: "app",
      path: "app",
      write: true,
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
