import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import MissingKeyNotice from "./index";

const mocks = vi.hoisted(() => ({
  admin: false,
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
      getUser: async () => ({ id: "u", admin: mocks.admin }),
    }),
  };
});

/** The reads made, by type. */
const reads = () => mocks.read.mock.calls.map(([type]) => type);

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
});

const MEMORY = {
  id: "k1",
  name: "mem-key",
  kind: Types.EncryptionKeyKind.Memory,
  initialized: false,
} as unknown as Types.EncryptionKeyEntity;

describe("MissingKeyNotice", () => {
  it("lets an admin initialize a Memory key", async () => {
    mocks.admin = true;
    mocks.read.mockResolvedValue(MEMORY);
    renderApp(<MissingKeyNotice encryptionKey={MEMORY} onInit={() => {}} />);
    expect(
      await screen.findByRole("button", { name: "Initialize Encryption Key" }),
    ).toBeInTheDocument();
    expect(screen.getByText("mem-key")).toBeInTheDocument();
  });

  /** Initializing takes `encryption_key:initialize` on the key. */
  it("lets a member holding encryption_key:initialize on it initialize it", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "GetMyAccess"
        ? {
            admin: false,
            grants: [
              {
                capability: "encryption_key:initialize",
                all: false,
                ids: ["k1"],
              },
            ],
          }
        : MEMORY,
    );
    renderApp(<MissingKeyNotice encryptionKey={MEMORY} onInit={() => {}} />);
    expect(
      await screen.findByRole("button", { name: "Initialize Encryption Key" }),
    ).toBeInTheDocument();
  });

  it("never asks anyone else for the key material", async () => {
    mocks.read.mockResolvedValue(MEMORY);
    renderApp(<MissingKeyNotice encryptionKey={MEMORY} onInit={() => {}} />);
    expect(
      await screen.findByText(/takes encryption_key:initialize on it/),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Initialize Encryption Key" }),
      ).not.toBeInTheDocument(),
    );
  });

  /** Without `encryption_key:list` the listing names no key: the
   * record's name does, its kind (and so any Initialize) unknown. */
  it("names a key the client does not list by the record's name", async () => {
    mocks.admin = true;
    mocks.read.mockResolvedValue({ admin: true, grants: [] });
    renderApp(
      <MissingKeyNotice
        encryptionKey={undefined}
        name="mem-key"
        onInit={() => {}}
      />,
    );
    expect(screen.getByText("mem-key").tagName).toBe("B");
    await waitFor(() => expect(reads()).toContain("GetMyAccess"));
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });

  it("names a listed key by the listing's name", () => {
    mocks.read.mockResolvedValue(MEMORY);
    renderApp(
      <MissingKeyNotice
        encryptionKey={MEMORY}
        name="old-name"
        onInit={() => {}}
      />,
    );
    expect(screen.getByText("mem-key")).toBeInTheDocument();
    expect(screen.queryByText("old-name")).not.toBeInTheDocument();
  });
});

describe("MissingKeyNotice on a Split key", () => {
  const SPLIT = {
    id: "k1",
    name: "split-key",
    kind: Types.EncryptionKeyKind.Split,
    initialized: false,
    parts: ["k2", "k3", "k4"],
    part_names: ["disk-part", "mem-part", "unlisted-part"],
  } as unknown as Types.EncryptionKeyEntity;
  const KEYS = [
    SPLIT,
    {
      id: "k2",
      name: "disk-part",
      kind: Types.EncryptionKeyKind.Disk,
      initialized: true,
    },
    { ...MEMORY, id: "k3", name: "mem-part" },
  ] as Types.EncryptionKeyEntity[];

  function serve(grants: unknown[] = []) {
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "ListEncryptionKeys":
          return KEYS;
        case "GetMyAccess":
          return { admin: mocks.admin, grants };
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
  }

  it("names the parts it waits for, and initializes them", async () => {
    mocks.admin = true;
    serve();
    renderApp(<MissingKeyNotice encryptionKey={SPLIT} onInit={() => {}} />);
    expect(
      await screen.findByRole("link", { name: "mem-part" }),
    ).toHaveAttribute("href", "/encryption-keys/k3");
    // A part the client does not list, by name.
    expect(screen.getByRole("link", { name: "unlisted-part" })).toHaveAttribute(
      "href",
      "/encryption-keys/k4",
    );
    // The loaded part needs nothing.
    expect(
      screen.queryByRole("link", { name: "disk-part" }),
    ).not.toBeInTheDocument();
    // The listed part awaiting initialization alone offers it.
    expect(
      await screen.findAllByRole("button", {
        name: "Initialize Encryption Key",
      }),
    ).toHaveLength(1);
    // The listing names each part's kind: no part is read.
    expect(reads()).not.toContain("GetEncryptionKey");
  });

  it("offers a part's Initialize only with encryption_key:initialize on it", async () => {
    serve([
      { capability: "encryption_key:initialize", all: false, ids: ["k1"] },
    ]);
    renderApp(<MissingKeyNotice encryptionKey={SPLIT} onInit={() => {}} />);
    await screen.findByRole("link", { name: "mem-part" });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(
      screen.queryByRole("button", { name: "Initialize Encryption Key" }),
    ).not.toBeInTheDocument();
  });
});
