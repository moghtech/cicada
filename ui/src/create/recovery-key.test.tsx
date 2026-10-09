import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateRecoveryKey from "./recovery-key";

const mocks = vi.hoisted(() => ({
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
    CicadaClient: () => ({ write: mocks.write }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

const DEVICE = {
  id: "d1",
  name: "web-1",
  enabled: true,
} as unknown as Types.DeviceRecord;

/** Opens the dialog and creates the key: its private key shows. */
async function createKey() {
  mocks.write.mockResolvedValue({ private_key: "R_recovery_R" });
  renderApp(<CreateRecoveryKey device={DEVICE} />);
  fireEvent.click(screen.getByRole("button", { name: "Create Recovery Key" }));
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(
    within(dialog).getByRole("button", { name: "Create Recovery Key" }),
  );
  return screen.findByDisplayValue("R_recovery_R");
}

const overlay = () =>
  document.querySelector(".mantine-Modal-overlay") as HTMLElement;

describe("CreateRecoveryKey", () => {
  it("creates a key for the device with the chosen expiry", async () => {
    await createKey();
    expect(mocks.write).toHaveBeenCalledWith("CreateRecoveryKey", {
      device: "d1",
      expires: expect.any(Number),
    });
  });

  it("closes on a click outside or Escape before a key exists", async () => {
    renderApp(<CreateRecoveryKey device={DEVICE} />);
    const open = screen.getByRole("button", { name: "Create Recovery Key" });
    fireEvent.click(open);
    await screen.findByRole("dialog");
    fireEvent.click(overlay());
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );

    fireEvent.click(open);
    fireEvent.keyDown(await screen.findByRole("dialog"), { key: "Escape" });
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
  });

  it("keeps the shown private key on a stray click or Escape", async () => {
    const key = await createKey();
    fireEvent.click(overlay());
    fireEvent.keyDown(key, { key: "Escape" });
    expect(screen.getByDisplayValue("R_recovery_R")).toBeInTheDocument();
    // No close button either: Done is the way out.
    expect(
      screen.queryByRole("button", { name: /close/i }),
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    fireEvent.click(screen.getByRole("button", { name: "Saved, close" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
  });
});
