import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import NodeLink from "./node-link";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return { ...actual, CicadaClient: () => ({ read: mocks.read }) };
});

const WARNING = "#EAB308";
const GOOD = "#22C55E";
const CRITICAL = "#EF0044";

/** A filesystem whose last sync failed (`last_error`) or not, and one
 * initialized key `k1`. */
function serve(last_error?: string) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetFilesystem":
        return { id: "fs-id", name: "configs", last_error };
      case "ListEncryptionKeys":
        return [{ id: "k1", name: "key", initialized: true }];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

const node = (kind: Types.NodeKind, encryption_key = "k1") =>
  ({
    id: `node-${kind}`,
    filesystem: "fs-id",
    inode: 2,
    parent: 1,
    name: kind === Types.NodeKind.File ? "app.env" : "apps",
    kind,
    encryption_key,
  }) as Types.NodeListItem;

async function iconColor(name: string) {
  const link = await screen.findByRole("link", { name });
  return () => link.querySelector("svg")?.getAttribute("stroke");
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

describe("NodeLink", () => {
  it("warns on files and folders of a filesystem whose sync is failing", async () => {
    serve("Failed to reach repository");
    renderApp(
      <>
        <NodeLink node={node(Types.NodeKind.File)} />
        <NodeLink node={node(Types.NodeKind.Folder)} />
      </>,
    );
    const file = await iconColor("app.env");
    const folder = await iconColor("apps");
    await waitFor(() => expect(file()).toBe(WARNING));
    await waitFor(() => expect(folder()).toBe(WARNING));
    // Both links share the filesystem's one read.
    expect(
      mocks.read.mock.calls.filter(([type]) => type === "GetFilesystem"),
    ).toHaveLength(1);
  });

  it("shows nodes of a synced filesystem as before", async () => {
    serve();
    renderApp(
      <>
        <NodeLink node={node(Types.NodeKind.File)} />
        <NodeLink node={node(Types.NodeKind.Folder)} />
      </>,
    );
    const file = await iconColor("app.env");
    const folder = await iconColor("apps");
    await waitFor(() => expect(file()).toBe(GOOD));
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs-id" }),
    );
    // No intention: the icon keeps the text colour.
    expect(folder()).toBe("currentColor");
  });

  it("reads the encryption keys for files only", async () => {
    serve();
    renderApp(<NodeLink node={node(Types.NodeKind.Folder)} />);
    await screen.findByRole("link", { name: "apps" });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs-id" }),
    );
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEncryptionKeys",
      expect.anything(),
    );
  });

  it("keeps a file whose key is not loaded critical", async () => {
    serve("Failed to reach repository");
    renderApp(<NodeLink node={node(Types.NodeKind.File, "k-missing")} />);
    const file = await iconColor("app.env");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetFilesystem", { id: "fs-id" }),
    );
    expect(file()).toBe(CRITICAL);
  });
});
