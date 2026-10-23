import { installDomShims, renderApp } from "@/test/render";
import {
  act,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import PoliciesPage from "./policies";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      getUser: async () => ({
        id: "me",
        username: "me",
        enabled: true,
        admin: mocks.admin,
      }),
    }),
  };
});
// The create form has reads of its own.
vi.mock("@/create/policy", () => ({
  default: () => <button>Create Policy</button>,
}));

const policy = (name: string, groups: string[]): Types.PolicyRecord => ({
  id: `pol-${name}`,
  name,
  enabled: true,
  groups,
  roles: [],
  role_names: [],
  capabilities: [],
  effective_capabilities: [],
  environments: [],
  environment_names: [],
  filesystems: [],
  filesystem_names: [],
  encryption_keys: [],
  encryption_key_names: [],
  providers: [],
  provider_names: [],
  managed_groups: [],
  created_at: "2026-10-21T10:00:00Z",
  updated_at: "2026-10-21T10:00:00Z",
});

/** A policy of payments, of payments and ops, of every user, and of
 * no group. */
const POLICIES = [
  policy("payments-readers", ["payments"]),
  policy("shared", ["payments", "ops"]),
  policy("everyone", ["*"]),
  policy("nobody", []),
];

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.grants = [];
});

function serve(policies = POLICIES) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListPolicies":
        return policies;
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** Whether the batch delete may select the row of `name`. */
const selectable = (name: string) => {
  const checkbox = within(screen.getByText(name).closest("tr")!).queryByRole(
    "checkbox",
  ) as HTMLInputElement | null;
  return !!checkbox && !checkbox.disabled;
};

describe("PoliciesPage batch delete", () => {
  /** A team lead deletes the policies of its managed groups alone. */
  it("selects the policies policy:delete reaches", async () => {
    mocks.admin = false;
    mocks.grants = [
      { capability: "policy:read", all: true, ids: [] },
      { capability: "policy:delete", all: false, ids: ["payments"] },
    ];
    serve();
    renderApp(<PoliciesPage />);
    await screen.findByText("payments-readers");
    await waitFor(() => expect(selectable("payments-readers")).toBe(true));
    // A group outside them, every user, or no group: out of reach.
    expect(selectable("shared")).toBe(false);
    expect(selectable("everyone")).toBe(false);
    expect(selectable("nobody")).toBe(false);
  });

  it("selects every policy with policy:delete on every group", async () => {
    mocks.admin = false;
    mocks.grants = [
      { capability: "policy:read", all: true, ids: [] },
      { capability: "policy:delete", all: true, ids: [] },
    ];
    serve();
    renderApp(<PoliciesPage />);
    await screen.findByText("payments-readers");
    await waitFor(() => expect(selectable("everyone")).toBe(true));
    for (const name of ["payments-readers", "shared", "nobody"]) {
      expect(selectable(name)).toBe(true);
    }
  });

  it("selects every policy for an admin", async () => {
    serve();
    renderApp(<PoliciesPage />);
    await screen.findByText("payments-readers");
    await waitFor(() => expect(selectable("nobody")).toBe(true));
    expect(selectable("everyone")).toBe(true);
  });
});

describe("PoliciesPage scopes", () => {
  /** Everything below app, and the environment named `*` under
   * other: its path reads like a subtree entry's name. */
  const SUBTREES = {
    ...policy("app-team", ["app"]),
    environments: ["env-app/*", "env-star"],
    environment_names: ["app/*", "other/*"],
  };

  it("tells what a subtree entry covers, by its entry", async () => {
    serve([SUBTREES]);
    renderApp(<PoliciesPage />);
    const subtree = await screen.findByText("app/*");
    fireEvent.mouseEnter(subtree.closest(".mantine-Pill-root")!);
    expect(
      await screen.findByText(
        "Every environment below app, current and future, but not app itself.",
      ),
    ).toBeInTheDocument();
    // An environment's own name: no hint.
    fireEvent.mouseEnter(
      screen.getByText("other/*").closest(".mantine-Pill-root")!,
    );
    await act(async () => {});
    expect(screen.queryByText(/^Every environment below other/)).toBeNull();
  });

  /** A path entry of the filesystems, named `<filesystem>/<path>`. */
  it("tells what a path entry covers", async () => {
    serve([
      {
        ...policy("cert-readers", ["ops"]),
        filesystems: ["fs-configs/certs/*", "fs-configs/app.env", "fs-logs"],
        filesystem_names: ["configs/certs/*", "configs/app.env", "logs"],
      },
    ]);
    renderApp(<PoliciesPage />);
    const folder = await screen.findByText("configs/certs/*");
    fireEvent.mouseEnter(folder.closest(".mantine-Pill-root")!);
    expect(
      await screen.findByText(
        "Everything below the folder certs of configs, current and future, but not the folder itself.",
      ),
    ).toBeInTheDocument();
    fireEvent.mouseEnter(
      screen.getByText("configs/app.env").closest(".mantine-Pill-root")!,
    );
    expect(
      await screen.findByText(
        "The file or folder at app.env of configs alone: a folder's modes and settings, not its contents nor its name.",
      ),
    ).toBeInTheDocument();
    // A whole filesystem: no hint.
    fireEvent.mouseEnter(
      screen.getByText("logs").closest(".mantine-Pill-root")!,
    );
    await act(async () => {});
    expect(screen.queryByText(/of logs/)).toBeNull();
  });
});
