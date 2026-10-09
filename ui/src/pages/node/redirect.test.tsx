import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { Route, Routes, useParams } from "react-router-dom";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import NodeRedirect from "./redirect";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  getUser: vi.fn(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      write: vi.fn(),
      getUser: mocks.getUser,
    }),
  };
});

/** Where the redirect lands: the node page's route. */
const Landing = () => {
  const { filesystem, inode } = useParams();
  return (
    <div>
      node page {filesystem}/{inode}
    </div>
  );
};

function renderRedirect(at: string) {
  return renderApp(
    <Routes>
      <Route path="/nodes/:node" element={<NodeRedirect />} />
      <Route path="/filesystems/:filesystem/:inode" element={<Landing />} />
    </Routes>,
    { path: "/*", at },
  );
}

beforeAll(installDomShims);
beforeEach(() => {
  mocks.getUser.mockImplementation(async () => ({ id: "user", admin: false }));
});
afterEach(() => {
  vi.clearAllMocks();
});

describe("NodeRedirect", () => {
  it("lands on the node's filesystem page through the info read", async () => {
    mocks.read.mockImplementation(async (type, params) => {
      if (type === "GetNodeInfo") {
        expect(params).toEqual({ id: "n1" });
        return { id: "n1", filesystem: "fs1", inode: 7 };
      }
      throw new Error(`unexpected read ${type}`);
    });
    renderRedirect("/nodes/n1");
    expect(await screen.findByText("node page fs1/7")).toBeInTheDocument();
    // The link never decrypts the file.
    expect(mocks.read.mock.calls.map(([type]) => type)).not.toContain(
      "GetNode",
    );
  });

  it("shows the 404 text when the node is gone", async () => {
    mocks.read.mockImplementation(async () => {
      throw { status: 404, result: { error: "Node not found" } };
    });
    renderRedirect("/nodes/gone");
    await waitFor(() =>
      expect(
        screen.getByText("404: No node found (it may be deleted)"),
      ).toBeInTheDocument(),
    );
  });
});
