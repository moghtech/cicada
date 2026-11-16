import { installDomShims, renderApp } from "@/test/render";
import { rowOf } from "@/test/rows";
import { fireEvent, screen, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import DevicesPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The client's admin flag. */
  admin: true,
  /** The client's grants (GetMyAccess), for a member. */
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
      getUser: async () => ({ id: "me", admin: mocks.admin }),
    }),
  };
});
// Only whether the table disables them, the groups offered, and an
// emptied pick matter here.
vi.mock("@/components/group-multi-selector", () => ({
  default: ({
    disabled,
    within,
    onChange,
  }: {
    disabled?: boolean;
    within?: "all" | string[];
    onChange?: (groups: string[]) => void;
  }) => (
    <>
      <input
        aria-label="groups"
        disabled={disabled}
        data-within={JSON.stringify(within)}
      />
      <button
        aria-label="clear groups"
        disabled={disabled}
        onClick={() => onChange?.([])}
      />
    </>
  ),
}));
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  CidrWhitelistInput: ({ disabled }: { disabled?: boolean }) => (
    <input aria-label="source ips" disabled={disabled} />
  ),
}));
// The create form has reads of its own.
vi.mock("@/create/device", () => ({
  default: () => <button>Create Device</button>,
}));

const device = (over: Partial<Types.DeviceRecord>) =>
  ({
    enabled: true,
    groups: [],
    cidr_whitelist: [],
    public_keys: [],
    connected: false,
    created_at: "2026-10-01T10:00:00Z",
    updated_at: "2026-10-01T10:00:00Z",
    ...over,
  }) as unknown as Types.DeviceRecord;

const DEVICES = [
  device({ id: "d1", name: "runner", groups: ["ops"] }),
  device({ id: "d2", name: "mixed", groups: ["ops", "prod"] }),
  device({ id: "d3", name: "loose" }),
];

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.grants = [];
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListDevices":
        return DEVICES;
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The enabled switch and the groups and source ip inputs of `name`'s
 * row, as disabled or not. */
async function rowControls(name: string) {
  const row = await rowOf(name);
  return {
    enabled: (within(row).getByRole("switch") as HTMLInputElement).disabled,
    groups: (within(row).getByLabelText("groups") as HTMLInputElement).disabled,
    sourceIps: (within(row).getByLabelText("source ips") as HTMLInputElement)
      .disabled,
  };
}

/** The row's selection checkbox for the batch delete, if any. */
async function checkbox(name: string) {
  return within(await rowOf(name)).queryByRole(
    "checkbox",
  ) as HTMLInputElement | null;
}

const LOCKED = { enabled: true, groups: true, sourceIps: true };
const OPEN = { enabled: false, groups: false, sourceIps: false };

/** A member managing the devices of `ops`. */
const OPS_MANAGER = [
  { capability: "device:list", all: false, ids: ["ops"] },
  { capability: "device:update", all: false, ids: ["ops"] },
];

describe("DevicesPage", () => {
  it("lets an admin edit every device, sending the change alone", async () => {
    serve();
    mocks.write.mockResolvedValue(DEVICES[0]);
    renderApp(<DevicesPage />);
    for (const { name } of DEVICES) {
      await vi.waitFor(async () =>
        expect(await rowControls(name)).toEqual(OPEN),
      );
    }
    fireEvent.click(within(await rowOf("runner")).getByRole("switch"));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateDevice", {
        id: "d1",
        enabled: false,
      }),
    );
  });
});

describe("DevicesPage capabilities", () => {
  it("edits the devices whose groups all fall within the managed groups", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    renderApp(<DevicesPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("runner")).toEqual(OPEN),
    );
    // Its groups picker offers the managed groups alone.
    expect(
      within(await rowOf("runner")).getByLabelText("groups"),
    ).toHaveAttribute("data-within", '["ops"]');
    // A group outside them, or no group at all: out of reach.
    expect(await rowControls("mixed")).toEqual(LOCKED);
    expect(await rowControls("loose")).toEqual(LOCKED);
  });

  /** Core reaches a device of no group with device:update on every
   * group alone. */
  it("keeps a group on a device it edits", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    renderApp(<DevicesPage />);
    await vi.waitFor(async () =>
      expect((await rowControls("runner")).groups).toBe(false),
    );
    fireEvent.click(
      within(await rowOf("runner")).getByRole("button", {
        name: "clear groups",
      }),
    );
    expect(notifications.show).toHaveBeenCalledWith({
      message: "Pick at least one of your managed groups.",
      color: "red",
    });
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("selects only the devices it may delete", async () => {
    mocks.admin = false;
    mocks.grants = [
      ...OPS_MANAGER,
      { capability: "device:delete", all: false, ids: ["ops"] },
    ];
    serve();
    renderApp(<DevicesPage />);
    await vi.waitFor(async () =>
      expect((await checkbox("runner"))?.disabled).toBe(false),
    );
    expect((await checkbox("mixed"))?.disabled ?? true).toBe(true);
    expect((await checkbox("loose"))?.disabled ?? true).toBe(true);
  });

  it("edits nobody without device:update", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "device:list", all: true, ids: [] }];
    serve();
    renderApp(<DevicesPage />);
    await screen.findByText("runner");
    await vi.waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    for (const { name } of DEVICES) {
      expect(await rowControls(name)).toEqual(LOCKED);
    }
  });

  it("offers the create with device:create, the delete with device:delete", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    const { unmount } = renderApp(<DevicesPage />);
    await screen.findByText("runner");
    await vi.waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(
      screen.queryByRole("button", { name: "Create Device" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Delete Devices?$/ }),
    ).not.toBeInTheDocument();
    unmount();

    mocks.grants = [
      ...OPS_MANAGER,
      { capability: "device:create", all: false, ids: ["ops"] },
      { capability: "device:delete", all: false, ids: ["ops"] },
    ];
    renderApp(<DevicesPage />);
    expect(
      await screen.findByRole("button", { name: "Create Device" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("button", { name: /^Delete Devices?$/ }),
    ).toBeInTheDocument();
  });
});
