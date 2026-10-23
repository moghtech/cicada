import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import TopbarNotifications from "./notifications";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  user: { admin: true },
  /** The global capabilities `GetMyAccess` lists for a member. */
  grants: [] as string[],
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
      getUser: async () => ({ id: "user_me", admin: mocks.user.admin }),
    }),
  };
});

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.user.admin = true;
  mocks.grants = [];
});

const SEEN_KEY = "user_me-notifications-seen-v1";

/** The targets the bell lists: the content, not the access side. */
const CONTENT_KINDS = [
  "Environment",
  "Secret",
  "SecretMapping",
  "Filesystem",
  "Node",
  "Checkpoint",
  "EncryptionKey",
  "Provider",
];

const ME = { kind: Types.ClientType.User, id: "user_me", name: "me" };
const OTHER = { kind: Types.ClientType.User, id: "user_other", name: "other" };

/** A write record, `minute` minutes into the hour. */
function write(
  minute: number,
  record: Partial<Types.LogRecord> = {},
): Types.LogRecord {
  const at = `2026-10-05T10:${String(minute).padStart(2, "0")}:00Z`;
  return {
    id: `log_${minute}`,
    operation: Types.LogOperation.Update,
    method: "UpdateSecret",
    actor: ME,
    ip: "10.0.0.1",
    count: 1,
    created_at: at,
    updated_at: at,
    ...record,
  };
}

const secret = (name: string): Types.LogTarget => ({
  kind: Types.LogTargetKind.Secret,
  id: `secret_${name}`,
  name,
  environments: [{ id: "env_prod", name: "prod" }],
});

/** Serves `logs` (newest first) as the trail's writes. */
function serve(logs: Types.LogRecord[]) {
  mocks.read.mockImplementation(async (type) => {
    if (type === "ListLogs") return logs;
    if (type === "GetMyAccess") {
      return {
        admin: false,
        grants: mocks.grants.map((capability) => ({
          capability,
          all: true,
          ids: [],
        })),
      };
    }
    throw new Error(`unexpected read ${type}`);
  });
}

const bell = () => screen.findByRole("button", { name: /^Notifications/ });

/** Opens the dropdown once its writes are in. */
async function open() {
  await waitFor(() => expect(mocks.read).toHaveBeenCalled());
  fireEvent.click(await bell());
  return screen.findByText("Recent writes");
}

/** The rows' titles, top to bottom. */
const titles = () =>
  screen
    .getAllByText(/^(Create|Update|Delete|Batch) /)
    .map((el) => el.textContent);

describe("topbar notifications", () => {
  it("lists the latest writes with what they changed and who made them", async () => {
    serve([
      write(3, {
        operation: Types.LogOperation.Delete,
        method: "DeleteFilesystem",
        actor: OTHER,
        target: {
          kind: Types.LogTargetKind.Filesystem,
          id: "fs_1",
          name: "configs",
          environments: [],
        },
      }),
      write(2, { target: secret("DATABASE_URL") }),
      write(1, {
        operation: Types.LogOperation.Create,
        method: "CreateNode",
        actor: {
          kind: Types.ClientType.Device,
          id: "device_1",
          name: "edge-1",
        },
        // A create recorded by name has no page to link.
        target: {
          kind: Types.LogTargetKind.Node,
          name: "app.toml",
          environments: [],
        },
      }),
    ]);
    renderApp(<TopbarNotifications />);
    await open();

    // Only the writes to the content are asked for, a page of
    // them: the access side's writes stay on the Logs page.
    expect(mocks.read).toHaveBeenCalledWith("ListLogs", {
      operations: ["Create", "Update", "Archive", "Delete"],
      target_kinds: CONTENT_KINDS,
      limit: 20,
    });
    expect(titles()).toEqual([
      "Delete Filesystem",
      "Update Secret",
      "Create Node",
    ]);
    const href = (name: string) =>
      screen.getByRole("link", { name }).getAttribute("href");
    expect(href("configs")).toBe("/filesystems/fs_1");
    expect(href("other")).toBe("/users/user_other");
    // A secret comes with its environment.
    expect(href("DATABASE_URL")).toBe("/secrets/secret_DATABASE_URL");
    expect(href("prod")).toBe("/environments/env_prod");
    expect(href("edge-1")).toBe("/devices/device_1");
    expect(screen.getByText("app.toml").closest("a")).toBeNull();
    // The whole trail of these writes is a click away, filtered
    // the same way.
    expect(href("Show all")).toBe(
      `/logs?operations=Create,Update,Archive,Delete&kinds=${CONTENT_KINDS.join(",")}`,
    );
  });

  it("says why a failed write failed", async () => {
    serve([
      write(1, {
        operation: Types.LogOperation.Delete,
        method: "DeleteEncryptionKey",
        error: "Encryption key is in use",
      }),
    ]);
    renderApp(<TopbarNotifications />);
    await open();
    expect(screen.getByText("Encryption key is in use")).toBeInTheDocument();
  });

  it("says so when nothing was written yet", async () => {
    serve([]);
    renderApp(<TopbarNotifications />);
    await open();
    expect(screen.getByText("No writes yet.")).toBeInTheDocument();
  });

  it("closes when a link is followed", async () => {
    serve([write(1, { target: secret("TOKEN") })]);
    renderApp(<TopbarNotifications />, { path: "*" });
    await open();
    fireEvent.click(screen.getByRole("link", { name: "TOKEN" }));
    await waitFor(() =>
      expect(screen.queryByText("Recent writes")).not.toBeInTheDocument(),
    );
  });

  it("shows no bell to a member without log:read, and reads no logs", async () => {
    mocks.user.admin = false;
    serve([write(1)]);
    renderApp(<TopbarNotifications />);
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    // Give the access time to load: a granted bell would show up.
    await expect(
      screen.findByRole("button", {}, { timeout: 200 }),
    ).rejects.toThrow();
    expect(mocks.read).not.toHaveBeenCalledWith("ListLogs", expect.anything());
  });

  it("shows the bell to a member holding log:read", async () => {
    mocks.user.admin = false;
    mocks.grants = ["log:read"];
    serve([write(1)]);
    renderApp(<TopbarNotifications />);
    expect(await bell()).toBeInTheDocument();
  });
});

describe("the unseen dot", () => {
  const unseen = () =>
    screen.findByRole("button", { name: "Notifications (unseen writes)" });
  const seen = () => screen.findByRole("button", { name: "Notifications" });

  it("is lit by someone else's write until the dropdown was opened", async () => {
    serve([write(2, { actor: OTHER }), write(1)]);
    renderApp(<TopbarNotifications />);
    fireEvent.click(await unseen());
    await seen();
    // Seen up to the newest write listed, by Core's clock.
    expect(JSON.parse(localStorage.getItem(SEEN_KEY)!)).toBe(
      "2026-10-05T10:02:00Z",
    );
  });

  it("stays off for writes seen before, and for the user's own", async () => {
    localStorage.setItem(SEEN_KEY, JSON.stringify("2026-10-05T10:02:00Z"));
    // The user's own write is newer than what they saw last.
    serve([write(3), write(2, { actor: OTHER })]);
    renderApp(<TopbarNotifications />);
    await waitFor(() => expect(mocks.read).toHaveBeenCalled());
    await expect(
      screen.findByRole(
        "button",
        { name: "Notifications (unseen writes)" },
        { timeout: 200 },
      ),
    ).rejects.toThrow();
    expect(await seen()).toBeInTheDocument();
  });

  it("is lit again by a write after the last one seen", async () => {
    localStorage.setItem(SEEN_KEY, JSON.stringify("2026-10-05T10:02:00Z"));
    serve([write(4, { actor: OTHER }), write(2, { actor: OTHER })]);
    renderApp(<TopbarNotifications />);
    expect(await unseen()).toBeInTheDocument();
  });

  it("counts a write which arrives while the dropdown is open as seen", async () => {
    serve([write(1, { actor: OTHER })]);
    renderApp(<TopbarNotifications />);
    fireEvent.click(await unseen());
    await screen.findByText("Recent writes");
    // The next write arrives; closing and reopening refetches.
    serve([write(5, { actor: OTHER }), write(1, { actor: OTHER })]);
    fireEvent.click(await bell());
    fireEvent.click(await bell());
    const list = (await screen.findByText("Recent writes")).parentElement!
      .parentElement!;
    await waitFor(() =>
      expect(within(list).getAllByText("Update Secret")).toHaveLength(2),
    );
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem(SEEN_KEY)!)).toBe(
        "2026-10-05T10:05:00Z",
      ),
    );
    expect(await seen()).toBeInTheDocument();
  });
});
