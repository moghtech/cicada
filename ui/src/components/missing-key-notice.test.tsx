import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import MissingKeyNotice from "./missing-key-notice";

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
});
