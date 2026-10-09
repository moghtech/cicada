import { installDomShims, renderApp } from "@/test/render";
import { act, screen, waitFor } from "@testing-library/react";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import FilesystemsPage from "./filesystems";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  getUser: vi.fn(),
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
      getUser: mocks.getUser,
    }),
  };
});
// The create form has its own reads: a button stands in for it.
vi.mock("@/create/filesystem", () => ({
  default: () => <button>Create Filesystem</button>,
}));

beforeAll(installDomShims);
beforeEach(() => {
  mocks.getUser.mockImplementation(async () => ({
    id: "user",
    admin: mocks.admin,
  }));
});

/** Waits for the signed in user to be in. */
async function userLoaded() {
  await waitFor(() => expect(mocks.getUser).toHaveBeenCalled());
  await act(async () => {});
}
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListFilesystems":
        return [];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

describe("FilesystemsTable", () => {
  it("leaves creating filesystems to admins", async () => {
    serve();
    renderApp(<FilesystemsPage />);
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "ListFilesystems",
        expect.anything(),
      ),
    );
    await userLoaded();
    expect(
      screen.queryByRole("button", { name: "Create Filesystem" }),
    ).not.toBeInTheDocument();
  });

  it("offers it to an admin", async () => {
    mocks.admin = true;
    serve();
    renderApp(<FilesystemsPage />);
    expect(
      await screen.findByRole("button", { name: "Create Filesystem" }),
    ).toBeInTheDocument();
  });
});
