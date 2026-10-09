import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ICONS } from "@/lib/icons";
import { planSecretProviderSave } from "@/lib/secret-provider";
import { ProviderPageHeader, useProviderPage } from "./provider-page";

const mocks = vi.hoisted(() => ({
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  show: vi.fn(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: mocks.show },
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      write: mocks.write,
      read: async () => [],
      getUser: async () => ({ id: "u", admin: true }),
    }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

const PROVIDER = {
  id: "sp1",
  name: "vault",
  kind: Types.SecretProviderKind.Vault,
  endpoint: "https://vault.test",
  credential_set: true,
  created_at: "2026-10-01T10:00:00Z",
  updated_at: "2026-10-01T10:00:00Z",
} as unknown as Types.SecretProviderRecord;

/** A provider page's header over the shared writes. */
function Header({ provider }: { provider: Types.SecretProviderRecord }) {
  const page = useProviderPage({
    provider,
    noun: "secret provider",
    writes: {
      update: "UpdateSecretProvider",
      moveKey: "UpdateSecretProviderEncryptionKey",
      restore: "RestoreSecretProvider",
      delete: "DeleteSecretProvider",
    },
    invalidate: ["ListSecretProviders"],
    listPath: "/secret-providers",
    plan: planSecretProviderSave,
  });
  return (
    <ProviderPageHeader
      page={page}
      provider={provider}
      entityType="Secret Provider"
      kind="Vault"
      icon={ICONS.SecretProvider}
      notes={{ archive: "Its mappings stop resolving.", purge: "Gone." }}
    />
  );
}

/** Opens the delete and confirms it. */
async function confirmDelete(action: string, note: RegExp) {
  fireEvent.click(await screen.findByRole("button", { name: action }));
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText(note)).toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole("button", { name: action }));
}

describe("ProviderPageHeader", () => {
  it("archives an active provider, saying so", async () => {
    mocks.write.mockResolvedValue(PROVIDER);
    renderApp(<Header provider={PROVIDER} />);
    await confirmDelete(
      "Delete Secret Provider",
      /^The provider moves to the Archive.*Its mappings stop resolving\.$/,
    );
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Moved secret provider to the Archive.",
        }),
      ),
    );
    expect(mocks.write).toHaveBeenCalledWith("DeleteSecretProvider", {
      id: "sp1",
    });
  });

  it("permanently deletes an archived one", async () => {
    mocks.write.mockResolvedValue(PROVIDER);
    renderApp(
      <Header provider={{ ...PROVIDER, archived: "2026-10-07T10:00:00Z" }} />,
    );
    await confirmDelete("Permanently Delete Secret Provider", /^Gone\.$/);
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Permanently deleted secret provider.",
        }),
      ),
    );
  });

  it("checks a rename against Core's rule first", async () => {
    renderApp(<Header provider={PROVIDER} />);
    fireEvent.click(await screen.findByTitle("Rename"));
    const input = screen.getByPlaceholderText("Enter name");
    fireEvent.change(input, { target: { value: "a\tb" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({ title: "Invalid name" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });
});
