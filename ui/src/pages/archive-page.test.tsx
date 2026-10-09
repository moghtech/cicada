import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import ArchivePage from "./archive";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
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
      getUser: async () => ({ id: "user", admin: mocks.admin }),
    }),
  };
});

/** One archived secret, as `ListArchive` lists it. */
const ARCHIVE = [
  {
    type: "Secret",
    item: {
      id: "secret-1",
      name: "OLD_TOKEN",
      environment: "env-1",
      environment_name: "app",
      archived: "2026-10-07T10:00:00Z",
      created_at: "2026-10-01T10:00:00Z",
      updated_at: "2026-10-01T10:00:00Z",
    },
  },
];

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListArchive":
        return ARCHIVE;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

const trash = () => document.querySelector("[class*='lucide-trash']");

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
});

describe("ArchivePage permanent delete", () => {
  it("leaves it to admins: a member restores only", async () => {
    serve();
    renderApp(<ArchivePage />);
    const row = await screen.findByText("OLD_TOKEN");
    await waitFor(() =>
      expect(screen.getAllByRole("button", { name: "Restore" })).toHaveLength(
        2,
      ),
    );
    expect(
      screen.queryByRole("button", { name: /^Permanently Delete/ }),
    ).not.toBeInTheDocument();
    expect(trash()).toBeNull();
    // The row's context menu offers the restore alone.
    fireEvent.contextMenu(row);
    expect(
      await screen.findByRole("menuitem", { name: "Restore" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("menuitem", { name: "Permanently Delete" }),
    ).not.toBeInTheDocument();
  });

  it("offers it to an admin", async () => {
    mocks.admin = true;
    serve();
    renderApp(<ArchivePage />);
    const row = await screen.findByText("OLD_TOKEN");
    // The batch delete (the rows' icon buttons are named per type).
    expect(
      await screen.findByRole("button", { name: "Permanently Delete Items" }),
    ).toBeInTheDocument();
    await waitFor(() => expect(trash()).not.toBeNull());
    fireEvent.contextMenu(row);
    expect(
      await screen.findByRole("menuitem", { name: "Permanently Delete" }),
    ).toBeInTheDocument();
  });
});
