import { installDomShims, renderApp } from "@/test/render";
import { focusManager } from "@tanstack/react-query";
import { act, fireEvent, screen, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import EnvironmentPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
  /** The global capabilities `GetMyAccess` lists for a member. */
  grants: [] as string[],
  /** Core's implied group access, for users and devices alike. */
  implied: false,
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
      write: mocks.write,
      getUser: async () => ({ id: "user", admin: mocks.admin }),
    }),
  };
});
// The sections around the configuration have their own reads and
// no part in these tests.
vi.mock("@/pages/environments/secrets", () => ({ default: () => null }));
vi.mock("@/pages/environments/mappings", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({ default: () => null }));

const KEYS = [
  { id: "k1", name: "key-one", initialized: true, default: true },
  { id: "k2", name: "key-two", initialized: true, default: false },
] as Types.EncryptionKeyEntity[];

const environment = (
  id: string,
  path: string,
  parent?: string,
): Types.EnvironmentRecord =>
  ({
    id,
    name: path.split("/").pop()!,
    parent,
    path,
    description: "",
    encryption_key: "k1",
    capabilities: Object.values(Types.Capability),
  }) as Types.EnvironmentRecord;

/** The environments Core holds, fresh per test (saves change them). */
let ENVIRONMENTS: Types.EnvironmentRecord[] = [];
beforeEach(() => {
  ENVIRONMENTS = [
    environment("app-id", "app"),
    environment("prod-id", "app/prod", "app-id"),
    environment("eu-id", "app/prod/eu", "prod-id"),
    environment("other-id", "other"),
  ];
});

/** The environments as a reader of their secrets sees them: no
 * `environment:*` capability. */
function asReader() {
  ENVIRONMENTS = ENVIRONMENTS.map((environment) => ({
    ...environment,
    capabilities: [Types.Capability.SecretList, Types.Capability.SecretRead],
  }));
}

/** Core's reads over the fixtures. `forbidden` environments (by id
 * or path) are refused as to a client without a grant on them. */
function serve(forbidden: string[] = []) {
  mocks.read.mockImplementation(async (type, params) => {
    const p = params as Record<string, unknown>;
    switch (type) {
      case "GetCoreInfo":
        return {
          title: "Cicada",
          default_checkpoint_retention: 10,
          implied_group_access: mocks.implied,
          user_implied_group_access: mocks.implied,
          device_implied_group_access: mocks.implied,
        };
      case "GetMyAccess":
        return {
          admin: false,
          grants: mocks.grants.map((capability) => ({
            capability,
            all: true,
            ids: [],
          })),
        };
      case "GetEnvironment": {
        const found = ENVIRONMENTS.find(
          (e) => e.id === p.environment || e.path === p.environment,
        );
        if (!found) {
          throw { status: 404, result: { error: "Not found" } };
        }
        if (forbidden.includes(found.id)) {
          throw { status: 403, result: { error: "Permission denied" } };
        }
        return found;
      }
      case "ListEnvironments": {
        if (p.parent) {
          return ENVIRONMENTS.filter((e) => e.parent === p.parent);
        }
        // In path order, searched by `terms`, one page of `limit`.
        const terms = (p.terms as string[] | undefined) ?? [];
        const listed = ENVIRONMENTS.filter(
          (e) =>
            !forbidden.includes(e.id) &&
            terms.every((term) => e.path!.includes(term)),
        ).sort((a, b) => a.path!.localeCompare(b.path!));
        const limit = (p.limit as number | undefined) ?? 0;
        return limit > 0 ? listed.slice(0, limit) : listed;
      }
      case "GetEncryptionKey":
        return KEYS.find((k) => k.id === p.id);
      case "ListEncryptionKeys":
        return KEYS;
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type, params) => {
    if (type !== "UpdateEnvironment") {
      throw new Error(`unexpected write ${type}`);
    }
    const { id, clear_checkpoint_retention, ...update } = params as {
      id: string;
      name?: string;
      parent?: string;
      clear_checkpoint_retention?: boolean;
    };
    const index = ENVIRONMENTS.findIndex((e) => e.id === id);
    const before = ENVIRONMENTS[index];
    const after = { ...before, ...update };
    if (clear_checkpoint_retention) delete after.checkpoint_retention;
    // A rename or move changes the path of the environment and of
    // its whole subtree.
    const parent = ENVIRONMENTS.find((e) => e.id === after.parent);
    after.parent = parent?.id;
    after.path = parent ? `${parent.path}/${after.name}` : after.name;
    ENVIRONMENTS = ENVIRONMENTS.map((e) =>
      e.id === id
        ? after
        : e.path!.startsWith(`${before.path}/`)
          ? { ...e, path: after.path + e.path!.slice(before.path!.length) }
          : e,
    );
    return after;
  });
}

const renderPage = (at: string) =>
  renderApp(<EnvironmentPage />, { path: "/environments/:environment", at });

/** The Configuration section's rows. The children table renders
 * its "Encryption Key" column header as a `p` too, but inside a
 * `th`; the row label is the one outside any header cell. */
async function configRow(
  label: "Description" | "Parent" | "Encryption Key" | "Checkpoint Retention",
) {
  const cells = await screen.findAllByText(label, { selector: "p" });
  const cell = cells.find((cell) => !cell.closest("th"));
  return within(cell!.parentElement as HTMLElement);
}

/** Opens a ResourceSelector (by the label it shows) and picks the
 * option labelled `option`. */
async function pick(
  row: ReturnType<typeof within>,
  selected: string,
  option: string,
) {
  fireEvent.click(await row.findByRole("button", { name: selected }));
  fireEvent.click(await screen.findByRole("option", { name: option }));
}

beforeAll(installDomShims);

afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.implied = false;
  focusManager.setFocused(undefined);
});

describe("EnvironmentPage configuration", () => {
  it("does not carry an unsaved key choice to the next environment", async () => {
    serve();
    renderPage("/environments/prod-id");

    const key = await configRow("Encryption Key");
    await pick(key, "key-one", "key-two");
    expect(key.getByRole("button", { name: "Save" })).toBeEnabled();

    // The parent's page, already cached by the Parent selector: the
    // page swaps records without a loading state in between.
    fireEvent.click(screen.getByRole("link", { name: "app" }));
    const appParent = await configRow("Parent");
    // `app` is a root.
    await appParent.findByRole("button", { name: "Root (no parent)" });
    expect(appParent.getByRole("button", { name: "Save" })).toBeDisabled();

    const appKey = await configRow("Encryption Key");
    expect(appKey.getByRole("button", { name: "key-one" })).toBeInTheDocument();
    expect(appKey.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("drops a saved key draft, following the record again", async () => {
    serve();
    renderPage("/environments/prod-id");

    const key = await configRow("Encryption Key");
    await pick(key, "key-one", "key-two");
    fireEvent.click(key.getByRole("button", { name: "Save" }));
    await key.findByRole("button", { name: "key-two" });
    expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
      id: "prod-id",
      encryption_key: "k2",
    });
    expect(key.getByRole("button", { name: "Save" })).toBeDisabled();

    // Someone else moves the environment back onto the first key:
    // the selector shows the record, not the saved draft.
    ENVIRONMENTS[1] = { ...ENVIRONMENTS[1], encryption_key: "k1" };
    act(() => {
      focusManager.setFocused(false);
      focusManager.setFocused(true);
    });
    await key.findByRole("button", { name: "key-one" });
    expect(key.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("keeps the draft when the save fails", async () => {
    serve();
    mocks.write.mockRejectedValue({
      status: 409,
      result: { error: "Encryption key not initialized" },
    });
    renderPage("/environments/prod-id");

    const key = await configRow("Encryption Key");
    await pick(key, "key-one", "key-two");
    fireEvent.click(key.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(mocks.write).toHaveBeenCalled());
    expect(key.getByRole("button", { name: "key-two" })).toBeInTheDocument();
    expect(key.getByRole("button", { name: "Save" })).toBeEnabled();
  });

  it("saves the description, following the record again", async () => {
    serve();
    renderPage("/environments/prod-id");

    const description = await configRow("Description");
    const input = await description.findByRole("textbox", {
      name: "Description",
    });
    expect(description.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "Production overrides" } });
    fireEvent.click(description.getByRole("button", { name: "Save" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
        id: "prod-id",
        description: "Production overrides",
      }),
    );
    // The saved record ends the draft.
    await vi.waitFor(() =>
      expect(description.getByRole("button", { name: "Save" })).toBeDisabled(),
    );
    expect(input).toHaveValue("Production overrides");
  });

  it("saves the checkpoint retention, and an emptied field as the clear", async () => {
    ENVIRONMENTS[1] = { ...ENVIRONMENTS[1], checkpoint_retention: 6 };
    serve();
    renderPage("/environments/prod-id");

    const row = await configRow("Checkpoint Retention");
    const input = await row.findByRole("textbox", {
      name: "Checkpoint Retention",
    });
    expect(input).toHaveValue("6");
    // A parent's is not inherited: Cicada's default, by its count.
    await vi.waitFor(() =>
      expect(input).toHaveAttribute(
        "placeholder",
        "Inherit: 10 (Cicada's default)",
      ),
    );
    expect(row.getByRole("button", { name: "Save" })).toBeDisabled();

    fireEvent.change(input, { target: { value: "" } });
    fireEvent.click(row.getByRole("button", { name: "Save" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
        id: "prod-id",
        clear_checkpoint_retention: true,
      }),
    );
    // The saved record ends the draft.
    await vi.waitFor(() =>
      expect(row.getByRole("button", { name: "Save" })).toBeDisabled(),
    );
    expect(input).toHaveValue("");

    fireEvent.change(input, { target: { value: "0" } });
    fireEvent.click(row.getByRole("button", { name: "Save" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenLastCalledWith("UpdateEnvironment", {
        id: "prod-id",
        checkpoint_retention: 0,
      }),
    );
  });

  it("shows a member the checkpoint retention, without the input", async () => {
    mocks.admin = false;
    asReader();
    ENVIRONMENTS[1] = { ...ENVIRONMENTS[1], checkpoint_retention: 0 };
    serve();
    renderPage("/environments/prod-id");

    const row = await configRow("Checkpoint Retention");
    expect(row.getByText("0 (keep all)")).toBeInTheDocument();
    expect(row.queryByRole("textbox")).not.toBeInTheDocument();
    expect(row.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("shows a member the description, without the input", async () => {
    mocks.admin = false;
    asReader();
    ENVIRONMENTS[1] = {
      ...ENVIRONMENTS[1],
      description: "Production overrides",
    };
    serve();
    renderPage("/environments/prod-id");

    const description = await configRow("Description");
    expect(description.getByText("Production overrides")).toBeInTheDocument();
    expect(description.queryByRole("textbox")).not.toBeInTheDocument();
  });

  it("hides the environment's own subtree from the parent options", async () => {
    serve();
    renderPage("/environments/app-id");

    const parent = await configRow("Parent");
    fireEvent.click(
      await parent.findByRole("button", { name: "Root (no parent)" }),
    );
    await screen.findByRole("option", { name: "other" });
    for (const path of ["app", "app/prod", "app/prod/eu"]) {
      expect(
        screen.queryByRole("option", { name: path }),
      ).not.toBeInTheDocument();
    }
  });

  /** The moved environments' readers start reading what the new
   * parent serves: Core takes environment:attach and secret:read on
   * it, implied group access on or off. */
  it("offers as new parents only those with environment:attach and secret:read", async () => {
    const { EnvironmentAttach, EnvironmentUpdate, SecretList, SecretRead } =
      Types.Capability;
    // A member: an admin's records carry every capability.
    mocks.admin = false;
    ENVIRONMENTS = [
      ...ENVIRONMENTS,
      {
        ...environment("blind-id", "blind"),
        capabilities: [EnvironmentAttach, EnvironmentUpdate],
      },
      {
        ...environment("reader-id", "reader"),
        capabilities: [SecretList, SecretRead, EnvironmentUpdate],
      },
    ];
    serve();
    renderPage("/environments/prod-id");

    const parent = await configRow("Parent");
    fireEvent.click(await parent.findByRole("button", { name: "app" }));
    await screen.findByRole("option", { name: "other" });
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual(["app", "other"]);
    for (const path of ["blind", "reader"]) {
      expect(
        screen.queryByRole("option", { name: path }),
      ).not.toBeInTheDocument();
    }
  });

  it("tells to search when the page of options is all its own subtree", async () => {
    // `a` sorts first and its subtree fills the selector page.
    ENVIRONMENTS = [
      environment("a-id", "a"),
      ...Array.from({ length: 10 }, (_, i) =>
        environment(`c${i}-id`, `a/c${i}`, "a-id"),
      ),
      environment("z-id", "z"),
    ];
    serve();
    renderPage("/environments/a-id");

    const parent = await configRow("Parent");
    fireEvent.click(
      await parent.findByRole("button", { name: "Root (no parent)" }),
    );
    expect(
      await screen.findByText("No options here: search by name to find more."),
    ).toBeInTheDocument();
    expect(screen.queryByText("No results.")).not.toBeInTheDocument();

    // The search reaches past the page.
    fireEvent.change(parent.getByPlaceholderText("Search"), {
      target: { value: "z" },
    });
    expect(
      await screen.findByRole("option", { name: "z" }),
    ).toBeInTheDocument();
  });

  it("names the parent from the path for a client granted only the child", async () => {
    mocks.admin = false;
    asReader();
    serve(["app-id"]);
    renderPage("/environments/prod-id");

    const parent = await configRow("Parent");
    const link = parent.getByRole("link");
    expect(link).toHaveTextContent("app");
    expect(link).toHaveAttribute("href", "/environments/app-id");
    expect(parent.queryByText("Unknown")).not.toBeInTheDocument();
    // Named without reading the (refused) parent.
    expect(mocks.read).not.toHaveBeenCalledWith("GetEnvironment", {
      environment: "app-id",
    });
  });

  it("follows a move made on a page opened by path", async () => {
    serve();
    // Where an ancestor breadcrumb, a log or a device mount links.
    renderPage("/environments/app");

    const parent = await configRow("Parent");
    await pick(parent, "Root (no parent)", "other");
    fireEvent.click(parent.getByRole("button", { name: "Save" }));

    // The path the page was opened at is gone (`other/app` now):
    // the page shows the moved record, and the draft ends.
    expect(await screen.findByRole("link", { name: "other" })).toHaveAttribute(
      "href",
      "/environments/other-id",
    );
    expect(
      screen.getAllByText((_, el) => el?.textContent === "other/app").length,
    ).toBeGreaterThan(0);
    expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
      id: "app-id",
      parent: "other-id",
    });
    expect(
      (await configRow("Parent")).getByRole("button", { name: "Save" }),
    ).toBeDisabled();
  });

  it("links every ancestor in the breadcrumbs", async () => {
    serve();
    renderPage("/environments/eu-id");

    await configRow("Parent");
    // The direct parent by id, the ones above it by path.
    expect(screen.getByRole("link", { name: "prod" })).toHaveAttribute(
      "href",
      "/environments/prod-id",
    );
    expect(screen.getByRole("link", { name: "app" })).toHaveAttribute(
      "href",
      "/environments/app",
    );
  });
});

describe("EnvironmentPage capabilities", () => {
  const {
    SecretList,
    SecretRead,
    EnvironmentList,
    MappingList,
    EnvironmentUpdate,
    EnvironmentRename,
    EnvironmentMove,
    EnvironmentAttach,
    EnvironmentDelete,
  } = Types.Capability;
  /** The reader role's environment capabilities: what a group named
   * like an environment's path gets there through implied access. */
  const READER = [SecretList, SecretRead, EnvironmentList, MappingList];
  /** Why a move is not offered without secret:read. */
  const MOVE_READ =
    "Moving it takes secret:read on it and on every environment below it.";
  /** Why a move is not offered without the reader role while implied
   * group access is on. */
  const MOVE_NAMED =
    "Moving it takes secret:list, secret:read, environment:list and mapping:list on it and on every environment below it.";
  /** The environments with `capabilities` on each. */
  const holding = (capabilities: Types.Capability[]) => {
    ENVIRONMENTS = ENVIRONMENTS.map((environment) => ({
      ...environment,
      capabilities,
    }));
  };

  afterEach(() => {
    mocks.grants = [];
  });

  /** A retention other than 0, or the clear, lets the next writes
   * remove checkpoints: Core takes `checkpoint:delete` for them too
   * (decision C-B-4), and the page offers only 0 without it. */
  it("offers only 0 (keep all) as the retention without checkpoint:delete", async () => {
    mocks.admin = false;
    holding([SecretList, SecretRead, EnvironmentUpdate]);
    ENVIRONMENTS[1] = { ...ENVIRONMENTS[1], checkpoint_retention: 6 };
    serve();
    renderPage("/environments/prod-id");
    const row = await configRow("Checkpoint Retention");
    expect(
      row.getByText(
        "Only 0 (keep all) can be set here: another count, or inheriting, takes checkpoint:delete.",
      ),
    ).toBeInTheDocument();
    expect(row.getByText("6")).toBeInTheDocument();
    expect(row.queryByRole("textbox")).toBeNull();
    fireEvent.click(row.getByRole("button", { name: "Keep all" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
        id: "prod-id",
        checkpoint_retention: 0,
      }),
    );
  });

  it("offers any retention with environment:update and checkpoint:delete", async () => {
    mocks.admin = false;
    holding([
      SecretList,
      SecretRead,
      EnvironmentUpdate,
      Types.Capability.CheckpointDelete,
    ]);
    serve();
    renderPage("/environments/prod-id");
    const row = await configRow("Checkpoint Retention");
    expect(
      await row.findByRole("textbox", { name: "Checkpoint Retention" }),
    ).toBeInTheDocument();
    expect(row.queryByText(/^Only 0 \(keep all\)/)).toBeNull();
  });

  it("offers the description and the key with environment:update", async () => {
    mocks.admin = false;
    holding([SecretList, SecretRead, EnvironmentUpdate]);
    serve();
    renderPage("/environments/prod-id");
    const description = await configRow("Description");
    expect(description.getByRole("textbox")).toBeInTheDocument();
    const key = await configRow("Encryption Key");
    expect(key.getByRole("button", { name: "key-one" })).toBeInTheDocument();
    // The path is not environment:update's: renaming takes
    // environment:rename, moving environment:move.
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    const parent = await configRow("Parent");
    expect(parent.getByRole("link", { name: "app" })).toBeInTheDocument();
    expect(parent.queryByRole("button")).not.toBeInTheDocument();
    // Archiving takes environment:delete.
    expect(
      screen.queryByRole("button", { name: "Delete Environment" }),
    ).not.toBeInTheDocument();
  });

  it("offers the rename alone with environment:rename", async () => {
    mocks.admin = false;
    holding([SecretList, SecretRead, EnvironmentRename]);
    serve();
    renderPage("/environments/prod-id");
    fireEvent.click(await screen.findByTitle("Rename"));
    const input = screen.getByPlaceholderText("Enter name");
    fireEvent.change(input, { target: { value: "staging" } });
    fireEvent.keyDown(input, { key: "Enter" });
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
        id: "prod-id",
        name: "staging",
      }),
    );
    const description = await configRow("Description");
    expect(description.queryByRole("textbox")).not.toBeInTheDocument();
    const parent = await configRow("Parent");
    expect(parent.queryByRole("button")).not.toBeInTheDocument();
  });

  it("offers the parent alone with environment:move", async () => {
    mocks.admin = false;
    holding([SecretList, SecretRead]);
    // The environment moves, under one taking it (attach and read).
    ENVIRONMENTS[1].capabilities = [SecretList, SecretRead, EnvironmentMove];
    ENVIRONMENTS[3].capabilities = [SecretList, SecretRead, EnvironmentAttach];
    serve();
    renderPage("/environments/prod-id");
    const parent = await configRow("Parent");
    await pick(parent, "app", "other");
    fireEvent.click(parent.getByRole("button", { name: "Save" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
        id: "prod-id",
        parent: "other-id",
      }),
    );
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    const description = await configRow("Description");
    expect(description.queryByRole("textbox")).not.toBeInTheDocument();
    const key = await configRow("Encryption Key");
    expect(key.queryByRole("button")).not.toBeInTheDocument();
  });

  /** A group named like the environment's path reads it without a
   * policy: while implied group access is on, a new name (a rename, a
   * move) takes what that group gets there, the reader role's
   * capabilities, not the value read alone (Core's naming rule). */
  it("leaves the rename and the move to the reader role while implied group access is on", async () => {
    mocks.admin = false;
    mocks.implied = true;
    mocks.grants = ["secret:list", "secret:read"];
    holding([SecretList, SecretRead, EnvironmentRename, EnvironmentMove]);
    serve();
    renderPage("/environments/prod-id");
    expect(
      await screen.findByText(
        "A group named like the environment's path reads it without a policy: renaming it takes secret:list, secret:read, environment:list and mapping:list on it and on every environment below it.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText(MOVE_NAMED)).toBeInTheDocument();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    const parent = await configRow("Parent");
    expect(parent.queryByRole("button")).not.toBeInTheDocument();
  });

  /** A move hands what it moves to the policies granting everything
   * below the new parent or one of its ancestors: Core takes
   * secret:read on it, implied group access on or off. A rename takes
   * nothing more while it is off. */
  it("leaves the move to secret:read while implied group access is off", async () => {
    mocks.admin = false;
    holding([SecretList, EnvironmentRename, EnvironmentMove]);
    serve();
    renderPage("/environments/prod-id");
    expect(await screen.findByText(MOVE_READ)).toBeInTheDocument();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(screen.queryByText(/renaming it takes/)).toBeNull();
    const parent = await configRow("Parent");
    expect(parent.getByRole("link", { name: "app" })).toBeInTheDocument();
    expect(parent.queryByRole("button")).not.toBeInTheDocument();
  });

  it("offers the rename and the move holding the reader role there", async () => {
    mocks.admin = false;
    mocks.implied = true;
    mocks.grants = [
      "secret:list",
      "secret:read",
      "environment:list",
      "mapping:list",
    ];
    holding([...READER, EnvironmentRename, EnvironmentMove]);
    serve();
    renderPage("/environments/prod-id");
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    const parent = await configRow("Parent");
    expect(parent.getByRole("button", { name: "app" })).toBeInTheDocument();
    expect(screen.queryByText(/renaming it takes/)).toBeNull();
    expect(screen.queryByText(/^Moving it takes/)).toBeNull();
  });

  it("offers the delete with environment:delete alone", async () => {
    mocks.admin = false;
    holding([SecretList, SecretRead, EnvironmentDelete]);
    serve();
    renderPage("/environments/prod-id");
    expect(
      await screen.findByRole("button", { name: "Delete Environment" }),
    ).toBeInTheDocument();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    const description = await configRow("Description");
    expect(description.queryByRole("textbox")).not.toBeInTheDocument();
  });

  /** Creating is global: `GetMyAccess` says whether the client
   * holds it. Nesting under this environment takes
   * environment:attach on it. */
  it.each([
    [[], false],
    [["environment:create"], true],
  ])("offers a child's create with %j: %s", async (grants, offered) => {
    mocks.admin = false;
    mocks.grants = grants;
    holding([SecretList, SecretRead, EnvironmentAttach]);
    serve();
    renderPage("/environments/prod-id");
    await configRow("Description");
    await vi.waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    await act(async () => {});
    expect(!!screen.queryByRole("button", { name: "Create Environment" })).toBe(
      offered,
    );
  });

  /** A child serves this environment's secrets, and a group named
   * like its path reads it while implied group access is on: Core
   * takes environment:attach here, and the reader role's
   * capabilities then too (the naming rule). */
  it.each([
    [[EnvironmentAttach], false, true],
    [[EnvironmentAttach], true, false],
    [[EnvironmentAttach, SecretRead], true, false],
    [[EnvironmentAttach, ...READER], true, true],
    [[SecretList, SecretRead, EnvironmentUpdate], false, false],
  ])(
    "offers a child's create holding %j here, implied group access %s: %s",
    async (capabilities, implied, offered) => {
      // A title left by an earlier case would pass for this one's.
      document.title = "";
      mocks.admin = false;
      mocks.grants = ["environment:create"];
      mocks.implied = implied;
      holding(capabilities);
      serve();
      renderPage("/environments/prod-id");
      await configRow("Description");
      // Core's info is in: the title and the implied access follow it.
      await vi.waitFor(() =>
        expect(document.title).toBe("app/prod | Environment | Cicada"),
      );
      await vi.waitFor(() =>
        expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
      );
      await act(async () => {});
      expect(
        !!screen.queryByRole("button", { name: "Create Environment" }),
      ).toBe(offered);
    },
  );
});

describe("EnvironmentPage rename", () => {
  it("applies the environment name rule before renaming", async () => {
    serve();
    const show = vi.spyOn(notifications, "show");
    renderPage("/environments/prod-id");

    /** Opens the header's name input, types `name` and submits it. */
    const rename = async (name: string) => {
      fireEvent.click(await screen.findByTitle("Rename"));
      const input = screen.getByPlaceholderText("Enter name");
      fireEvent.change(input, { target: { value: name } });
      fireEvent.keyDown(input, { key: "Enter" });
    };

    // A `+` would split every environment list naming it.
    await rename("blue+green");
    await vi.waitFor(() =>
      expect(show).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Invalid name",
          message: expect.stringContaining("'+'"),
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    await rename("staging");
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateEnvironment", {
        id: "prod-id",
        name: "staging",
      }),
    );
    show.mockRestore();
  });
});
