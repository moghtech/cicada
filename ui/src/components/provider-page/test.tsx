import { installDomShims, renderApp } from "@/test/render";
import { unloadPrevented } from "@/test/unload";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ProviderPageHeader, useProviderPage } from "./index";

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
  id: "prov1",
  name: "vault",
  kind: Types.ProviderKind.Vault,
  serves: [
    Types.ProviderResource.EncryptionKeys,
    Types.ProviderResource.Secrets,
  ],
  endpoint: "https://vault.test",
  credential_set: true,
  created_at: "2026-10-01T10:00:00Z",
  updated_at: "2026-10-01T10:00:00Z",
} as unknown as Types.ProviderRecord;

/** The provider page's header over the shared writes. */
function Header({ provider }: { provider: Types.ProviderRecord }) {
  const page = useProviderPage({
    provider,
    invalidate: ["ListProviders"],
  });
  return (
    <ProviderPageHeader
      page={page}
      provider={provider}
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
  it("names the kind", async () => {
    renderApp(<Header provider={PROVIDER} />);
    expect(await screen.findByText("Vault / OpenBao")).toBeInTheDocument();
  });

  it("archives an active provider, saying so", async () => {
    mocks.write.mockResolvedValue(PROVIDER);
    renderApp(<Header provider={PROVIDER} />);
    await confirmDelete(
      "Delete Provider",
      /^The provider moves to the Archive.*Its mappings stop resolving\.$/,
    );
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Moved provider to the Archive.",
        }),
      ),
    );
    expect(mocks.write).toHaveBeenCalledWith("DeleteProvider", {
      id: "prov1",
    });
  });

  it("permanently deletes an archived one", async () => {
    mocks.write.mockResolvedValue(PROVIDER);
    renderApp(
      <Header provider={{ ...PROVIDER, archived: "2026-10-07T10:00:00Z" }} />,
    );
    await confirmDelete("Permanently Delete Provider", /^Gone\.$/);
    await waitFor(() =>
      expect(mocks.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "Permanently deleted provider.",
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

describe("useProviderPage draft", () => {
  /** The config draft, typed into the page's Config. */
  function Draft({ provider }: { provider: Types.ProviderRecord }) {
    const page = useProviderPage({
      provider,
      invalidate: ["ListProviders"],
    });
    return (
      <>
        <button onClick={() => page.setUpdate({ credential: "s.rotated" })}>
          Type
        </button>
        <button onClick={() => page.setUpdate({})}>Reset</button>
        <button onClick={() => page.save().catch(() => {})}>Save</button>
      </>
    );
  }

  /** The draft lives only in memory (it may hold a credential): a
   * reload loses it. */
  it("asks before unloading while the config holds an unsaved edit", async () => {
    mocks.write.mockResolvedValue(PROVIDER);
    const { unmount } = renderApp(<Draft provider={PROVIDER} />);
    expect(unloadPrevented()).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Type" }));
    expect(unloadPrevented()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(unloadPrevented()).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Type" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateProvider",
        expect.objectContaining({ id: "prov1", credential: "s.rotated" }),
      ),
    );
    await waitFor(() => expect(unloadPrevented()).toBe(false));

    fireEvent.click(screen.getByRole("button", { name: "Type" }));
    expect(unloadPrevented()).toBe(true);
    unmount();
    expect(unloadPrevented()).toBe(false);
  });
});
