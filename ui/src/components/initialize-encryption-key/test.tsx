import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import InitializeEncryptionKey from "./index";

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
    CicadaClient: () => ({ read: mocks.read, write: mocks.write }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

const key = (kind: Types.EncryptionKeyKind) => ({
  id: "k1",
  name: "mem-key",
  kind,
});

describe("InitializeEncryptionKey", () => {
  /** Every caller holds the key's record: a read of its own left
   * the cell blank while in flight. */
  it("shows its target at once, reading nothing", () => {
    // A read would never answer.
    mocks.read.mockImplementation(() => new Promise(() => {}));
    renderApp(
      <InitializeEncryptionKey
        encryptionKey={key(Types.EncryptionKeyKind.Memory)}
      />,
    );
    expect(
      screen.getByRole("button", { name: "Initialize Encryption Key" }),
    ).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalled();
  });

  it.each([Types.EncryptionKeyKind.Disk, Types.EncryptionKeyKind.Database])(
    "offers nothing for a %s key, which loads its own material",
    (kind) => {
      renderApp(<InitializeEncryptionKey encryptionKey={key(kind)} />);
      expect(screen.queryAllByRole("button")).toHaveLength(0);
      expect(mocks.read).not.toHaveBeenCalled();
    },
  );

  it("initializes the key it was handed", async () => {
    mocks.write.mockResolvedValue({});
    const onInit = vi.fn();
    renderApp(
      <InitializeEncryptionKey
        encryptionKey={key(Types.EncryptionKeyKind.Memory)}
        onInit={onInit}
      />,
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Initialize Encryption Key" }),
    );
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("mem-key")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText(/^Key/), {
      target: { value: "material" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Initialize" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("InitializeEncryptionKey", {
        id: "k1",
        key: "material",
      }),
    );
    await waitFor(() => expect(onInit).toHaveBeenCalled());
  });

  it("asks a Split key for its combined key", async () => {
    renderApp(
      <InitializeEncryptionKey
        encryptionKey={key(Types.EncryptionKeyKind.Split)}
        target={({ onClick }) => (
          <button onClick={onClick}>Uninitialized</button>
        )}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Uninitialized" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText(/^Combined Key/)).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalled();
  });
});
