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
vi.mock("@/components/access-section", () => ({
  AccessSection: () => null,
  AccessBadge: () => null,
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
/** The fingerprint of its post-quantum key, as Periphery logs it
 * after the public key (`Public Key: <public key>.<fingerprint>`). */
const FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";
/** Another key pair's. */
const OTHER_PUBLIC =
  "MCowBQYDK2VwAyEAkm0q3lbBqVgNn6mRzQAQ0UQZdUXBi9wOyKCSi6ijt5s=";
/** And its fingerprint (made up: the UI checks the form alone). */
const OTHER_FINGERPRINT = "c2s/3Kt6Iuw6x0n0JXgRZJYIQcVu3XaHq3rqJ1+Zq0Q=";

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

function serve(device = DEVICE) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      case "GetDevice":
        return device;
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

/** Saves the Config: its Save, then the one of the dialog listing
 * the changes. */
async function save() {
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

/** What the browser keeps of the page: its drafts. */
const stored = () =>
  Object.keys(localStorage)
    .map((key) => localStorage.getItem(key))
    .join("\n");

/** The public key rows. */
const keyInputs = () => screen.getAllByPlaceholderText("Enter public key");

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

describe("DevicePage public keys", () => {
  const PRIVATE =
    "-----BEGIN PRIVATE KEY----- MC4CAQAwBQYDK2VwBCIEIFAKE -----END PRIVATE KEY-----";

  /** The device's private key never leaves the device: one pasted
   * in a public key's place is refused, stays out of the draft the
   * browser keeps, and is never sent. */
  it("keeps a pasted private key out of the draft", async () => {
    member("device:read", "device:credential");
    serve();
    await renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Add key" }));
    const input = keyInputs()[1];
    fireEvent.change(input, { target: { value: OTHER_PUBLIC } });
    await waitFor(() => expect(stored()).toContain(OTHER_PUBLIC));
    fireEvent.change(input, { target: { value: PRIVATE } });
    const refusal =
      "This is a private key, which never leaves the device. Paste its public key: the device logs it when it starts, and keeps it in the .pub file beside its key file";
    expect(await screen.findByText(refusal)).toBeInTheDocument();
    expect(input).toHaveValue(PRIVATE);
    expect(stored()).not.toContain("PRIVATE KEY");
    expect(stored()).not.toContain(OTHER_PUBLIC);
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: refusal, color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("refuses to save without a public key", async () => {
    member("device:read", "device:credential");
    serve();
    await renderPage();
    await screen.findByRole("button", { name: "Add key" });
    fireEvent.change(keyInputs()[0], { target: { value: " " } });
    const rule = "A device needs at least one public key";
    expect(await screen.findByText(rule)).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: rule, color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  /** As Core stores the list: blank rows dropped, a PEM by its
   * body. */
  it("saves the keys without the blank rows", async () => {
    member("device:read", "device:credential");
    serve();
    mocks.write.mockResolvedValue(DEVICE);
    await renderPage();
    const add = await screen.findByRole("button", { name: "Add key" });
    fireEvent.click(add);
    fireEvent.click(add);
    fireEvent.change(keyInputs()[2], {
      target: {
        value: `-----BEGIN PUBLIC KEY----- ${OTHER_PUBLIC} -----END PUBLIC KEY-----`,
      },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateDevice", {
        id: "dev1",
        public_keys: [PUBLIC, OTHER_PUBLIC],
      }),
    );
  });
});

/** Each key Core keeps the fingerprint of its post-quantum key of
 * (enrolled) is shown so, and a row takes the key with its
 * fingerprint, as the device logs it. */
describe("DevicePage post-quantum keys", () => {
  const TWO_KEYS = {
    ...DEVICE,
    public_keys: [
      {
        public_key: PUBLIC,
        post_quantum: FINGERPRINT,
        created_at: "2026-10-01T10:00:00Z",
      },
      { public_key: OTHER_PUBLIC, created_at: "2026-10-02T10:00:00Z" },
    ],
  } as unknown as Types.DeviceRecord;

  it("shows which keys are enrolled", async () => {
    member("device:read", "device:credential");
    serve(TWO_KEYS);
    await renderPage();
    await screen.findByRole("button", { name: "Add key" });
    const statuses = screen.getAllByTestId("post-quantum-status");
    expect(statuses.map((status) => status.textContent)).toEqual([
      "Enrolled",
      "Not enrolled",
    ]);
    // Still the saved key's, given with its fingerprint.
    fireEvent.change(keyInputs()[1], {
      target: { value: `${OTHER_PUBLIC}.${OTHER_FINGERPRINT}` },
    });
    expect(
      screen.getAllByTestId("post-quantum-status").map((s) => s.textContent),
    ).toEqual(["Enrolled", "Not enrolled"]);
  });

  it("saves a key with its fingerprint, which enrolls it", async () => {
    member("device:read", "device:credential");
    serve(TWO_KEYS);
    mocks.write.mockResolvedValue(TWO_KEYS);
    await renderPage();
    await screen.findByRole("button", { name: "Add key" });
    fireEvent.change(keyInputs()[1], {
      target: { value: ` ${OTHER_PUBLIC}.${OTHER_FINGERPRINT}` },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateDevice", {
        id: "dev1",
        public_keys: [PUBLIC, `${OTHER_PUBLIC}.${OTHER_FINGERPRINT}`],
      }),
    );
  });

  it("refuses a malformed fingerprint, saying where the right one is", async () => {
    member("device:read", "device:credential");
    serve(TWO_KEYS);
    await renderPage();
    await screen.findByRole("button", { name: "Add key" });
    fireEvent.change(keyInputs()[1], {
      target: { value: `${OTHER_PUBLIC}.not-a-fingerprint` },
    });
    const hint = await screen.findByText(
      /Paste the whole Public Key the device logs when it starts/,
    );
    expect(hint).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: hint.textContent, color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("shows the recovery keys enrolled", async () => {
    member("device:read", "device:credential");
    serve();
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return { admin: false, grants: mocks.grants };
        case "GetDevice":
          return DEVICE;
        case "ListRecoveryKeys":
          return [
            {
              id: "rec1",
              device: "dev1",
              public_key: OTHER_PUBLIC,
              post_quantum: OTHER_FINGERPRINT,
              created_at: "2026-10-03T10:00:00Z",
            },
          ];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    await renderPage();
    // A column of the recovery keys table.
    expect(await screen.findByText("Post-Quantum")).toBeInTheDocument();
    await screen.findByRole("button", { name: "Add key" });
    // The recovery key (its section comes first), then the device's
    // one key, which is not enrolled.
    expect(
      screen.getAllByTestId("post-quantum-status").map((s) => s.textContent),
    ).toEqual(["Enrolled", "Not enrolled"]);
  });
});

/** A device created without a key, prepared with its groups and
 * settings: nothing connects as it until a recovery key gives it its
 * first key. */
describe("DevicePage without a key", () => {
  const KEYLESS = { ...DEVICE, public_keys: [] } as Types.DeviceRecord;
  const awaits =
    "This device has no key yet. A recovery key gives it its first.";

  it("says the device awaits a recovery key", async () => {
    member("device:read", "device:credential");
    serve(KEYLESS);
    await renderPage();
    expect(await screen.findByText(awaits)).toBeInTheDocument();
    expect(
      screen.getAllByRole("button", { name: "Create Recovery Key" }).length,
    ).toBeGreaterThan(0);
    expect(screen.queryByPlaceholderText("Enter public key")).toBeNull();
  });

  /** Without device:credential there is nothing to add: the empty
   * list says so. */
  it("shows a viewer that it holds no keys", async () => {
    member("device:read");
    serve(KEYLESS);
    await renderPage();
    expect(await screen.findByText(awaits)).toBeInTheDocument();
    expect(screen.getByText("No keys.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add key" })).toBeNull();
  });

  /** Core clears the keys without device:read: none listed is then
   * no device without a key. */
  it("says nothing of keys it cannot see", async () => {
    member("device:update");
    serve(KEYLESS);
    await renderPage();
    expect(
      await screen.findByText("This device has never connected to Core."),
    ).toBeInTheDocument();
    expect(screen.queryByText(awaits)).toBeNull();
  });

  /** It may stay without one: a blank row asks for no key, can be
   * removed, and is nothing to save. */
  it("needs no key", async () => {
    member("device:read", "device:credential");
    serve(KEYLESS);
    await renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Add key" }));
    expect(keyInputs()).toHaveLength(1);
    expect(
      screen.queryByText("A device needs at least one public key"),
    ).toBeNull();
    expect(
      screen.getByRole("button", { name: "Remove this key" }),
    ).toBeEnabled();
    await save();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(notifications.show).not.toHaveBeenCalledWith(
      expect.objectContaining({ color: "red" }),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("takes a key entered by hand", async () => {
    member("device:read", "device:credential");
    serve(KEYLESS);
    mocks.write.mockResolvedValue(KEYLESS);
    await renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Add key" }));
    fireEvent.change(keyInputs()[0], { target: { value: OTHER_PUBLIC } });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateDevice", {
        id: "dev1",
        public_keys: [OTHER_PUBLIC],
      }),
    );
  });
});

/** A device a trusted issuer reviews its workload tokens with: Core
 * leaves its keys, recovery keys and delete to an admin. Nothing the
 * page reads tells a member so (the issuers are an admin's read), so
 * Core's refusal reaches it as Core words it. */
describe("DevicePage review device", () => {
  const refusal = (action: string) => ({
    status: 403,
    result: {
      error: `The device reviews the workload tokens of a trusted issuer, and whoever connects as it vouches for every rule of that issuer: only an admin may ${action}`,
    },
  });
  const shown = (type: string, action: string) =>
    expect(notifications.show).toHaveBeenCalledWith({
      title: `Write request ${type} failed`,
      message: `${refusal(action).result.error} | See console for details`,
      color: "red",
    });

  it("shows Core's refusal of new keys as it is", async () => {
    member("device:read", "device:credential");
    serve();
    mocks.write.mockRejectedValue(refusal("set its public keys"));
    await renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Add key" }));
    fireEvent.change(keyInputs()[1], { target: { value: OTHER_PUBLIC } });
    await save();
    await waitFor(() => shown("UpdateDevice", "set its public keys"));
  });

  it("shows Core's refusal of the delete as it is", async () => {
    member("device:read", "device:delete");
    serve();
    mocks.write.mockRejectedValue(refusal("delete it"));
    await renderPage();
    const trash = await waitFor(() => {
      const button = document
        .querySelector("[class*='lucide-trash']")
        ?.closest("button");
      expect(button).toBeTruthy();
      return button!;
    });
    fireEvent.click(trash);
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Delete Device",
      }),
    );
    await waitFor(() => shown("DeleteDevice", "delete it"));
    expect(mocks.write).toHaveBeenCalledWith("DeleteDevice", { id: "dev1" });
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
