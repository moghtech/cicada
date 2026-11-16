import { CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { rowOf } from "@/test/rows";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import RolesPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
vi.mock("@/create/role", () => ({
  default: () => <button>Create Role</button>,
}));

/** A built-in role someone edited. */
const MODIFIED: Types.RoleEntity = {
  ...ROLES[1],
  auto_update: false,
  includes: [],
  capabilities: [Types.Capability.SecretRead],
  policies: ["pol-1", "pol-2"],
};

/** A custom role no policy grants. */
const SPARE: Types.RoleEntity = {
  ...CUSTOM_ROLE,
  id: "role_01jspare",
  name: "spare",
  description: "Nothing yet.",
  capabilities: [],
  policies: [],
};

/** The listing: the base role, the modified reader, the custom
 * deployers (a policy grants it) and the spare one. */
const LISTED = [ROLES[0], MODIFIED, CUSTOM_ROLE, SPARE];

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  mocks.admin = true;
  mocks.grants = [];
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      case "ListRoles":
        return LISTED;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (_type, params) =>
    LISTED.filter((role) =>
      (params as { ids: string[] }).ids.includes(role.id),
    ),
  );
}

/** The table row of the role `name`. */
async function row(name: string) {
  return within(await rowOf(name));
}

/** Whether the row of `name` can be selected for the batch delete. */
async function selectable(name: string) {
  return !(
    (await row(name)).getByRole("checkbox", {
      name: "Select row",
    }) as HTMLInputElement
  ).disabled;
}

describe("RolesPage", () => {
  it("lists the built-in and custom roles, marking the modified ones", async () => {
    serve();
    renderApp(<RolesPage />);
    const base = await row("base");
    expect(base.getByText("Built-in")).toBeInTheDocument();
    expect(base.queryByText("Modified")).not.toBeInTheDocument();
    expect(base.getByText("4 capabilities")).toBeInTheDocument();
    expect(base.getByText("0 policies")).toBeInTheDocument();

    const reader = await row("reader");
    expect(reader.getByText("Built-in")).toBeInTheDocument();
    expect(reader.getByText("Modified")).toBeInTheDocument();
    expect(reader.getByText("1 capability")).toBeInTheDocument();
    expect(reader.getByText("2 policies")).toBeInTheDocument();

    const deployers = await row("deployers");
    expect(deployers.getByText("Custom")).toBeInTheDocument();
    expect(deployers.queryByText("Built-in")).not.toBeInTheDocument();
    expect(deployers.getByText("Read and create secrets.")).toBeInTheDocument();
    expect(deployers.getByText("2 capabilities")).toBeInTheDocument();
    expect(deployers.getByText("1 policy")).toBeInTheDocument();
    // Each links to its page, by id.
    expect(deployers.getByRole("link", { name: "deployers" })).toHaveAttribute(
      "href",
      "/roles/role_01jdeployers",
    );
  });

  /** Core deletes a custom role no policy grants: a built-in role is a
   * 400, one in use a 409 refusing the whole batch. */
  it("deletes the custom roles no policy grants", async () => {
    serve();
    renderApp(<RolesPage />);
    expect(await selectable("base")).toBe(false);
    expect(await selectable("reader")).toBe(false);
    expect(await selectable("deployers")).toBe(false);
    expect(await selectable("spare")).toBe(true);

    fireEvent.click((await row("spare")).getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Delete Role" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("spare")).toBeInTheDocument();
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Delete Role" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("BatchDeleteRoles", {
        ids: ["role_01jspare"],
      }),
    );
  });

  it("offers the create to role:create, the delete to role:delete", async () => {
    mocks.admin = false;
    mocks.grants = [{ capability: "role:read", all: true, ids: [] }];
    serve();
    const { unmount } = renderApp(<RolesPage />);
    await row("spare");
    // Give the access time to load: granted controls would show up.
    await expect(
      screen.findByRole("button", { name: "Create Role" }, { timeout: 200 }),
    ).rejects.toThrow();
    expect(await selectable("spare")).toBe(false);
    expect(
      screen.queryByRole("button", { name: /^Delete Roles?$/ }),
    ).not.toBeInTheDocument();
    unmount();

    mocks.grants = [
      { capability: "role:read", all: true, ids: [] },
      { capability: "role:create", all: true, ids: [] },
      { capability: "role:delete", all: true, ids: [] },
    ];
    renderApp(<RolesPage />);
    expect(
      await screen.findByRole("button", { name: "Create Role" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete Roles" })).toBeDisabled();
    await waitFor(async () => expect(await selectable("spare")).toBe(true));
  });

  it("searches the names", async () => {
    serve();
    renderApp(<RolesPage />);
    await row("base");
    fireEvent.change(screen.getByPlaceholderText("search..."), {
      target: { value: "DEPLOY" },
    });
    await waitFor(() =>
      expect(screen.queryByText("base")).not.toBeInTheDocument(),
    );
    expect(screen.getByText("deployers")).toBeInTheDocument();
    expect(screen.queryByText("spare")).not.toBeInTheDocument();
  });
});
