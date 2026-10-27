import { useMyAccess } from "@/lib/access";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { PolicyMembersSection } from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The viewer's admin flag. */
  admin: true,
  /** The viewer's grants (GetMyAccess), for a member. */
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
        id: "user_viewer",
        username: "viewer",
        enabled: true,
        admin: mocks.admin,
      }),
    }),
  };
});

const user = (
  id: string,
  groups: string[],
  over: Partial<Types.UserListItem> = {},
) =>
  ({
    id: `user_${id}`,
    username: id,
    avatar: "",
    enabled: true,
    admin: false,
    groups,
    created_at: "2026-10-21T10:00:00Z",
    updated_at: "2026-10-21T10:00:00Z",
    ...over,
  }) as Types.UserListItem;

const device = (id: string, groups: string[]) =>
  ({
    id: `dev_${id}`,
    name: id,
    enabled: true,
    groups,
    public_keys: [],
  }) as unknown as Types.DeviceRecord;

/** alice and carol share a group with the policy, bob does not, and
 * dave is an admin in ops. */
const USERS = [
  user("alice", ["ops"]),
  user("bob", ["prod"]),
  user("carol", ["dev", "web"]),
  user("dave", ["ops"], { admin: true }),
  user("erin", []),
];
const DEVICES = [device("runner", ["ops"]), device("edge", ["edge"])];

/** Core's group filter: the principals in one of the groups,
 * every one without a filter. */
function inGroups<T extends { groups: string[] }>(
  principals: T[],
  params: unknown,
) {
  const { groups = [] } = params as { groups?: string[] };
  return groups.length
    ? principals.filter((principal) =>
        principal.groups.some((group) => groups.includes(group)),
      )
    : principals;
}

function serve() {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetMyAccess":
        return { admin: mocks.admin, grants: mocks.grants };
      case "ListUsers":
        return inGroups(USERS, params);
      case "ListDevices":
        return inGroups(DEVICES, params);
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** Shows once the viewer's access is known. */
function AccessKnown() {
  return useMyAccess().loaded ? <span>access known</span> : null;
}

async function renderMembers(
  policy: Pick<Types.PolicyRecord, "groups" | "enabled">,
) {
  renderApp(
    <>
      <AccessKnown />
      <PolicyMembersSection policy={policy} />
    </>,
  );
  await screen.findByText("access known");
}

/** The members row of `label` ("Users", "Devices"). */
const membersOf = (label: string) =>
  within(screen.getByRole("group", { name: `Member ${label.toLowerCase()}` }));

/** The links of a members row, as their hrefs. */
const hrefs = (label: string) =>
  membersOf(label)
    .queryAllByRole("link")
    .map((link) => link.getAttribute("href"));

/** The reads made, by type. */
const reads = () => mocks.read.mock.calls.map(([type]) => type);

/** A member viewer holding `capabilities` everywhere. */
function asMember(...capabilities: string[]) {
  mocks.admin = false;
  mocks.grants = capabilities.map((capability) => ({
    capability,
    all: true,
    ids: [],
  }));
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.grants = [];
});

describe("PolicyMembersSection", () => {
  it("lists the users and devices in one of the policy's groups", async () => {
    serve();
    await renderMembers({ groups: ["ops", "dev"], enabled: true });
    await waitFor(() =>
      expect(hrefs("Users")).toEqual([
        "/users/user_alice",
        "/users/user_carol",
        "/users/user_dave",
      ]),
    );
    expect(membersOf("Users").getByText("3")).toBeInTheDocument();
    // An admin holds everything regardless, marked.
    expect(membersOf("Users").getByText("Admin")).toBeInTheDocument();
    expect(hrefs("Devices")).toEqual(["/devices/dev_runner"]);
    expect(
      screen.getByText(
        "The users and devices in one of this policy's groups. The policy applies to them.",
      ),
    ).toBeInTheDocument();
    // Filtered in the query, by the policy's groups.
    expect(mocks.read).toHaveBeenCalledWith("ListUsers", {
      limit: 0,
      groups: ["ops", "dev"],
    });
    expect(mocks.read).toHaveBeenCalledWith("ListDevices", {
      limit: 0,
      groups: ["ops", "dev"],
    });
  });

  it("applies a policy for everyone to every user and every device", async () => {
    serve();
    await renderMembers({ groups: ["*"], enabled: true });
    await waitFor(() => expect(hrefs("Users")).toHaveLength(USERS.length));
    await waitFor(() => expect(hrefs("Devices")).toHaveLength(DEVICES.length));
    // Everyone: no group filter on either listing.
    expect(mocks.read).toHaveBeenCalledWith("ListUsers", {
      limit: 0,
      groups: [],
    });
    expect(mocks.read).toHaveBeenCalledWith("ListDevices", {
      limit: 0,
      groups: [],
    });
    expect(
      screen.getByText(
        "This policy applies to every user and every device, current and future.",
      ),
    ).toBeInTheDocument();
  });

  it("says a policy without groups applies to nobody", async () => {
    serve();
    await renderMembers({ groups: [], enabled: true });
    expect(
      screen.getByText("This policy names no group. It applies to nobody."),
    ).toBeInTheDocument();
    expect(reads()).not.toContain("ListUsers");
    expect(reads()).not.toContain("ListDevices");
  });

  it("says a disabled policy grants its members nothing", async () => {
    serve();
    await renderMembers({ groups: ["ops"], enabled: false });
    expect(
      screen.getByText(
        "The users and devices in one of this policy's groups. The policy applies to them. It is disabled, so it grants them nothing.",
      ),
    ).toBeInTheDocument();
  });

  it("lists nothing the viewer may not read", async () => {
    asMember("policy:read");
    serve();
    await renderMembers({ groups: ["ops"], enabled: true });
    expect(
      membersOf("Users").getByText("Listing the users takes user:read."),
    ).toBeInTheDocument();
    expect(
      membersOf("Devices").getByText(
        "Listing the devices takes device:list.",
      ),
    ).toBeInTheDocument();
    expect(reads()).not.toContain("ListUsers");
    expect(reads()).not.toContain("ListDevices");
  });

  /** device:list lists the devices it is held over: on some groups,
   * those groups' devices. */
  it("lists the devices to a viewer holding device:list on some groups", async () => {
    asMember("policy:read");
    mocks.grants.push({ capability: "device:list", all: false, ids: ["ops"] });
    serve();
    await renderMembers({ groups: ["ops"], enabled: true });
    expect(
      await membersOf("Devices").findByText(
        "You see the devices in your managed groups.",
      ),
    ).toBeInTheDocument();
    expect(reads()).toContain("ListDevices");
  });

  /** Another device capability lists nothing: the list is held
   * itself. */
  it("lists no devices to a viewer holding another device capability", async () => {
    asMember("policy:read");
    mocks.grants.push({
      capability: "device:command",
      all: false,
      ids: ["ops"],
    });
    serve();
    await renderMembers({ groups: ["ops"], enabled: true });
    expect(
      membersOf("Devices").getByText(/^Listing the devices takes /),
    ).toBeInTheDocument();
    expect(reads()).not.toContain("ListDevices");
  });

  it("tells a viewer without admin what the listings leave out", async () => {
    asMember("policy:read", "user:read");
    mocks.grants.push({ capability: "device:list", all: false, ids: ["ops"] });
    serve();
    await renderMembers({ groups: ["ops"], enabled: true });
    expect(
      await membersOf("Users").findByText("Admins show to admins only."),
    ).toBeInTheDocument();
    expect(
      membersOf("Devices").getByText(
        "You see the devices in your managed groups.",
      ),
    ).toBeInTheDocument();
  });

  it("shows a long list's first members, the rest a click away", async () => {
    serve();
    const many = Array.from({ length: 15 }, (_, i) =>
      user(`u${String(i).padStart(2, "0")}`, ["ops"]),
    );
    mocks.read.mockImplementation(async (type) =>
      type === "ListUsers"
        ? many
        : type === "GetMyAccess"
          ? { admin: true, grants: [] }
          : [],
    );
    await renderMembers({ groups: ["ops"], enabled: true });
    await waitFor(() => expect(hrefs("Users")).toHaveLength(12));
    fireEvent.click(
      membersOf("Users").getByRole("button", { name: "Show 3 more" }),
    );
    expect(hrefs("Users")).toHaveLength(15);
  });
});
