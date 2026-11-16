import { installDomShims, renderApp } from "@/test/render";
import { rowOf } from "@/test/rows";
import { fireEvent, screen, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import OnboardingKeysPage from "./index";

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
vi.mock("@/create/onboarding-key", () => ({
  default: () => <button>Create Onboarding Key</button>,
}));

const onboardingKey = (over: Partial<Types.OnboardingKeyRecord>) =>
  ({
    public_key: "MCowBQYDK2VwAyEAkm0q3lbBqVgNn6mRzQAQ0UQZdUXBi9wOyKCSi6ijt5s=",
    enabled: true,
    groups: [],
    cidr_whitelist: [],
    created_at: "2026-10-01T10:00:00Z",
    updated_at: "2026-10-01T10:00:00Z",
    ...over,
  }) as Types.OnboardingKeyRecord;

const KEYS = [
  onboardingKey({ id: "ok1", name: "runners", groups: ["ops"] }),
  onboardingKey({ id: "ok2", name: "mixed", groups: ["ops", "prod"] }),
  onboardingKey({ id: "ok3", name: "loose" }),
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
      case "ListOnboardingKeys":
        return KEYS;
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** The groups and source ip inputs of `name`'s row, as disabled or
 * not. */
async function rowControls(name: string) {
  const row = await rowOf(name);
  return {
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

const LOCKED = { groups: true, sourceIps: true };
const OPEN = { groups: false, sourceIps: false };

/** A member managing the onboarding keys of `ops`. */
const OPS_MANAGER = [
  { capability: "onboarding_key:list", all: false, ids: ["ops"] },
  { capability: "onboarding_key:update", all: false, ids: ["ops"] },
];

describe("OnboardingKeysPage", () => {
  /** An admin reaches every key, one of no group included. */
  it("lets an admin edit every key, saying it saved", async () => {
    serve();
    mocks.write.mockResolvedValue({ ...KEYS[0], groups: [] });
    renderApp(<OnboardingKeysPage />);
    for (const { name } of KEYS) {
      await vi.waitFor(async () =>
        expect(await rowControls(name)).toEqual(OPEN),
      );
    }
    fireEvent.click(
      within(await rowOf("runners")).getByRole("button", {
        name: "clear groups",
      }),
    );
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateOnboardingKey", {
        id: "ok1",
        groups: [],
      }),
    );
    await vi.waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: "Updated onboarding key 'runners'.",
        color: "green",
      }),
    );
  });
});

describe("OnboardingKeysPage capabilities", () => {
  it("edits the keys whose groups all fall within the managed groups", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    renderApp(<OnboardingKeysPage />);
    await vi.waitFor(async () =>
      expect(await rowControls("runners")).toEqual(OPEN),
    );
    // Its groups picker offers the managed groups alone.
    expect(
      within(await rowOf("runners")).getByLabelText("groups"),
    ).toHaveAttribute("data-within", '["ops"]');
    // A group outside them, or no group at all: out of reach.
    expect(await rowControls("mixed")).toEqual(LOCKED);
    expect(await rowControls("loose")).toEqual(LOCKED);
  });

  /** Core reaches a key of no group with onboarding_key:update on
   * every group alone. */
  it("keeps a group on a key it edits", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    renderApp(<OnboardingKeysPage />);
    await vi.waitFor(async () =>
      expect((await rowControls("runners")).groups).toBe(false),
    );
    fireEvent.click(
      within(await rowOf("runners")).getByRole("button", {
        name: "clear groups",
      }),
    );
    expect(notifications.show).toHaveBeenCalledWith({
      message: "Pick at least one of your managed groups.",
      color: "red",
    });
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("selects only the keys it may delete", async () => {
    mocks.admin = false;
    mocks.grants = [
      ...OPS_MANAGER,
      { capability: "onboarding_key:delete", all: false, ids: ["ops"] },
    ];
    serve();
    renderApp(<OnboardingKeysPage />);
    await vi.waitFor(async () =>
      expect((await checkbox("runners"))?.disabled).toBe(false),
    );
    expect((await checkbox("mixed"))?.disabled ?? true).toBe(true);
    expect((await checkbox("loose"))?.disabled ?? true).toBe(true);
  });

  it("edits nothing without onboarding_key:update", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "onboarding_key:list", all: true, ids: [] }];
    serve();
    renderApp(<OnboardingKeysPage />);
    await screen.findByText("runners");
    await vi.waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    for (const { name } of KEYS) {
      expect(await rowControls(name)).toEqual(LOCKED);
    }
  });

  it("offers the create with onboarding_key:create, the delete with onboarding_key:delete", async () => {
    mocks.admin = false;
    mocks.grants = OPS_MANAGER;
    serve();
    const { unmount } = renderApp(<OnboardingKeysPage />);
    await screen.findByText("runners");
    await vi.waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(
      screen.queryByRole("button", { name: "Create Onboarding Key" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /^Delete Onboarding Keys?$/ }),
    ).not.toBeInTheDocument();
    unmount();

    mocks.grants = [
      ...OPS_MANAGER,
      { capability: "onboarding_key:create", all: false, ids: ["ops"] },
      { capability: "onboarding_key:delete", all: false, ids: ["ops"] },
    ];
    renderApp(<OnboardingKeysPage />);
    expect(
      await screen.findByRole("button", { name: "Create Onboarding Key" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("button", { name: /^Delete Onboarding Keys?$/ }),
    ).toBeInTheDocument();
  });
});
