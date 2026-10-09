import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateSecretMapping from "./secret-mapping";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
      getUser: async () => ({ id: "me", admin: true }),
    }),
  };
});
vi.mock("@/components/resource-selector", () => ({ default: () => null }));

/** A draft left from a Vault Path mapping (with a field) switched to
 * Map, its position input cleared. */
const DRAFT = {
  name: "vault",
  environment: "env-1",
  provider: "sp1",
  position: "",
  mode: Types.SecretMappingMode.Map,
  path: "secret/app",
  field: "value",
};

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
});

describe("CreateSecretMapping", () => {
  it("sends neither a cleared position nor a field Map mode hides", async () => {
    localStorage.setItem(
      draftStorageKey("test-user", "create-secret-mapping-draft-v2"),
      JSON.stringify(DRAFT),
    );
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetSecretProvider":
          return { id: "sp1", name: "vault", kind: "Vault" };
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    mocks.write.mockResolvedValue({});
    renderApp(<CreateSecretMapping />);
    fireEvent.click(screen.getByRole("button", { name: "Create Mapping" }));
    const submit = await screen.findByRole("button", {
      name: "Create Secret Mapping",
    });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "GetSecretProvider",
        expect.anything(),
      ),
    );
    fireEvent.click(submit);
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateSecretMapping", {
        name: "vault",
        environment: "env-1",
        provider: "sp1",
        position: undefined,
        mode: Types.SecretMappingMode.Map,
        path: "secret/app",
        field: undefined,
      }),
    );
  });
});

describe("CreateSecretMapping under a KV mount", () => {
  it("takes a Path mode mapping reading names directly under the mount", async () => {
    localStorage.setItem(
      draftStorageKey("test-user", "create-secret-mapping-draft-v2"),
      JSON.stringify({
        ...DRAFT,
        mode: Types.SecretMappingMode.Path,
        path: "",
        field: "",
      }),
    );
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetSecretProvider":
          return {
            id: "sp1",
            name: "vault",
            kind: "Vault",
            kv_mount: "teams/a",
          };
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    mocks.write.mockResolvedValue({});
    renderApp(<CreateSecretMapping />);
    fireEvent.click(screen.getByRole("button", { name: "Create Mapping" }));
    expect(
      await screen.findByText(/under the KV mount teams\/a/),
    ).toBeVisible();
    fireEvent.click(
      screen.getByRole("button", { name: "Create Secret Mapping" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateSecretMapping",
        expect.objectContaining({
          mode: Types.SecretMappingMode.Path,
          path: undefined,
        }),
      ),
    );
  });
});
