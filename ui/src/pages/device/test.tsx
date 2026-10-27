import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import DevicePage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The client's grants (GetMyAccess): a member's. */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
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
      getUser: async () => ({ id: "member", admin: false }),
    }),
  };
});
// The sections around the config have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/group-policies", () => ({
  GroupPoliciesSection: () => null,
  AccessBadge: () => null,
}));
vi.mock("@/components/effective-access", () => ({
  EffectiveAccessSection: () => null,
}));
vi.mock("@/create/recovery-key", () => ({
  default: () => <button>Create Recovery Key</button>,
}));
// The groups picker is a button emptying the groups, beside the
// error the page gives it.
vi.mock("@/components/group-multi-selector", () => ({
  default: ({
    onChange,
    error,
    disabled,
  }: {
    onChange: (groups: string[]) => void;
    error?: string | null;
    disabled?: boolean;
  }) => (
    <>
      <button onClick={() => onChange([])} disabled={disabled}>
        Clear groups
      </button>
      {error && <p>{error}</p>}
    </>
  ),
}));

const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";

const DEVICE = {
  id: "dev1",
  name: "runner",
  enabled: true,
  groups: ["ops"],
  cidr_whitelist: [],
  public_keys: [{ public_key: PUBLIC, created_at: "2026-10-01T10:00:00Z" }],
  connected: false,
  created_at: "2026-10-01T10:00:00Z",
  updated_at: "2026-10-01T10:00:00Z",
} as unknown as Types.DeviceRecord;

/** A member holding `capabilities` over the ops group. */
function member(...capabilities: string[]) {
  mocks.grants = capabilities.map((capability) => ({
    capability,
    all: false,
    ids: ["ops"],
  }));
}

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      case "GetDevice":
        return DEVICE;
      case "ListRecoveryKeys":
        return [];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The page, once the member's access is in. */
async function renderPage() {
  renderApp(<DevicePage />, { path: "/devices/:device", at: "/devices/dev1" });
  await screen.findAllByText("runner");
  await waitFor(() =>
    expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
  );
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.grants = [];
});

describe("DevicePage capabilities", () => {
  /** The public keys and the recovery keys take device:credential
   * alone: no device:update needed. */
  it("offers the keys to device:credential, seen through device:read", async () => {
    member("device:read", "device:credential");
    serve();
    await renderPage();
    expect(
      await screen.findByRole("button", { name: "Add key" }),
    ).toBeInTheDocument();
    // The section's actions show twice: for phones, and for the rest.
    expect(
      screen.getAllByRole("button", { name: "Create Recovery Key" }).length,
    ).toBeGreaterThan(0);
    // The settings are device:update's.
    expect(screen.getByRole("button", { name: "Clear groups" })).toBeDisabled();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
  });

  it("leaves the keys to device:credential", async () => {
    member("device:update");
    serve();
    await renderPage();
    expect(
      await screen.findByRole("button", { name: "Clear groups" }),
    ).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Add key" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Create Recovery Key" }),
    ).toBeNull();
  });

  /** Core reaches a device of no group with device:update on every
   * group alone: the save keeps a group. */
  it("keeps a group on a device it saves", async () => {
    member("device:update");
    serve();
    await renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: "Clear groups" }),
    );
    const rule = "Pick at least one of your managed groups.";
    expect(await screen.findByText(rule)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: rule, color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });
});

describe("DevicePage key tier", () => {
  /** The public keys and the recovery keys are the record's read:
   * Core clears the keys and refuses the recovery keys without
   * device:read on the device, so the page says so instead. */
  it("hides the keys without device:read", async () => {
    member("device:update", "device:credential");
    serve();
    await renderPage();
    expect(
      await screen.findByText("Seeing the keys takes device:read."),
    ).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListRecoveryKeys",
      expect.anything(),
    );
  });

  it("shows the keys with device:read", async () => {
    member("device:read");
    serve();
    await renderPage();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ListRecoveryKeys", {
        device: "dev1",
      }),
    );
    expect(
      screen.queryByText("Seeing the keys takes device:read."),
    ).not.toBeInTheDocument();
  });
});
