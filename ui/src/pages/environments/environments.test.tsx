import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EnvironmentsPage from "./environments";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async () => ({
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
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
vi.mock("@/components/resource-link", () => ({
  default: () => null,
  EnvironmentLink: ({ path }: { path: string }) => <span>{path}</span>,
}));

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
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
