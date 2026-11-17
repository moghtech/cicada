import { installDomShims, renderApp } from "@/test/render";
import { unloadPrevented } from "@/test/unload";
import { fireEvent, screen, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SecretPage from "./index";
import { Types } from "cicada_client";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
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
      getUser: async () => ({ id: "admin", admin: mocks.admin }),
    }),
  };
});
// Monaco needs a real browser: a plain element holding the value,
// and a button typing into an editable one.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: ({
    value,
    onValueChange,
  }: {
    value: string;
    onValueChange?: (value: string) => void;
  }) => (
    <>
      <pre data-testid="editor">{value}</pre>
      {onValueChange && (
        <button onClick={() => onValueChange(value + "?sslmode=require")}>
          Type
        </button>
      )}
    </>
  ),
  MonacoDiffEditor: () => null,
}));
// The sections around the header have their own reads and no part
// in these tests.
vi.mock("@/components/checkpoint-table", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({ default: () => null }));
// The environment selector is a button picking OTHER_ENVIRONMENT.
vi.mock("@/components/resource-selector", () => ({
  default: ({ onSelect }: { onSelect: (id: string) => void }) => (
    <button onClick={() => onSelect(OTHER_ENVIRONMENT)}>Environment</button>
  ),
}));

const OTHER_ENVIRONMENT = "other-id";

const SECRET = {
  id: "secret-id",
  name: "DB_URL",
  environment: "prod-id",
  environment_name: "app/prod",
  encryption_key: "k1",
  encryption_key_name: "key-one",
  data: "postgres://db",
};

/** Another secret in the same environment. */
const OTHER_SECRET = { ...SECRET, id: "other-secret-id", name: "API_KEY" };

/** Every secret capability: an admin's, or a writer's that purges. */
const ALL_SECRET = Object.values(Types.Capability).filter((capability) =>
  capability.startsWith("secret:"),
);

/** A secret's metadata, as GetSecretInfo answers: no value. */
const info = ({ data: _, ...secret }: { data?: string }) => secret;

function serve(
  secret: object = SECRET,
  capabilities: Types.Capability[] = ALL_SECRET,
  /** The rest of the environment's record. */
  environment: Partial<Types.EnvironmentRecord> = {},
) {
  mocks.read.mockImplementation(async (type, params) => {
    const other = (params as { id?: string }).id === OTHER_SECRET.id;
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetSecretInfo":
        return info(other ? OTHER_SECRET : secret);
      case "GetSecret":
        return other ? OTHER_SECRET : secret;
      case "GetEnvironment":
        return {
          id: "prod-id",
          name: "prod",
          parent: "app-id",
          path: "app/prod",
          capabilities,
          ...environment,
        };
      case "ListEncryptionKeys":
        return [{ id: "k1", name: "key-one", initialized: true }];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type, params) => {
    if (type === "RestoreSecret") return { ...secret, archived: undefined };
    if (type !== "UpdateSecret") throw new Error(`unexpected write ${type}`);
    return { ...SECRET, ...(params as object) };
  });
}

/** Renames through the entity header: opens the name input, types
 * `name` and submits it with Enter. */
async function rename(name: string) {
  fireEvent.click(await screen.findByTitle("Rename"));
  const input = screen.getByPlaceholderText("Enter name");
  fireEvent.change(input, { target: { value: name } });
  fireEvent.keyDown(input, { key: "Enter" });
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
});

describe("SecretPage rename", () => {
  it("applies the secret name rule before renaming", async () => {
    serve();
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });

    // A `:` would split every template reference to the name.
    await rename("db:url");
    await vi.waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Invalid name",
          message: expect.stringContaining("':'"),
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    await rename("DB_URI");
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecret", {
        id: "secret-id",
        name: "DB_URI",
      }),
    );
  });
});

describe("SecretPage move", () => {
  it("does not carry a picked environment to the next secret", async () => {
    serve();
    const { navigate } = renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    fireEvent.click(await screen.findByRole("button", { name: "Environment" }));
    expect(screen.getByRole("button", { name: "Move Secret" })).toBeEnabled();

    // The omni search links straight to the other secret.
    await navigate("/secrets/other-secret-id");
    await screen.findAllByText("API_KEY");
    expect(screen.getByRole("button", { name: "Move Secret" })).toBeDisabled();
  });
});

describe("SecretPage unsaved value", () => {
  /** The value's draft lives only in memory: a reload loses it. */
  it("asks before unloading while the value holds an unsaved edit", async () => {
    serve();
    mocks.write.mockImplementation(async (type, params) => {
      if (type !== "UpdateSecretData") {
        throw new Error(`unexpected write ${type}`);
      }
      return { ...SECRET, ...(params as object) };
    });
    const { unmount } = renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    const type = await screen.findByRole("button", { name: "Type" });
    expect(unloadPrevented()).toBe(false);

    fireEvent.click(type);
    expect(screen.getByTestId("editor")).toHaveTextContent(
      "postgres://db?sslmode=require",
    );
    expect(unloadPrevented()).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(unloadPrevented()).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Type" }));
    expect(unloadPrevented()).toBe(true);
    // The value's Save (the retention's comes below it).
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateSecretData",
        expect.objectContaining({
          id: "secret-id",
          data: "postgres://db?sslmode=require",
        }),
      ),
    );
    await vi.waitFor(() => expect(unloadPrevented()).toBe(false));

    fireEvent.click(screen.getByRole("button", { name: "Type" }));
    expect(unloadPrevented()).toBe(true);
    unmount();
    expect(unloadPrevented()).toBe(false);
  });
});

describe("SecretPage envelope", () => {
  it("rotates the secret's envelope", async () => {
    serve();
    mocks.write.mockImplementation(async (type) => {
      if (type !== "RotateSecretEnvelopeKey") {
        throw new Error(`unexpected write ${type}`);
      }
      return SECRET;
    });
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    fireEvent.click(
      await screen.findByRole("button", { name: "Rotate Envelope" }),
    );
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RotateSecretEnvelopeKey", {
        id: "secret-id",
      }),
    );
  });
});

describe("SecretPage checkpoint retention", () => {
  /** The secret capabilities and `checkpoint:delete`, which a count
   * other than 0, or the clear, takes too (decision C-B-4). */
  const RETAINING = [...ALL_SECRET, Types.Capability.CheckpointDelete];
  const page = () =>
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
  /** The Configuration section's retention row. */
  async function row() {
    const label = await screen.findByText("Checkpoint Retention", {
      selector: "p",
    });
    return within(label.parentElement as HTMLElement);
  }

  it("saves the secret's own count, and an emptied field as the clear", async () => {
    serve({ ...SECRET, checkpoint_retention: 9 }, RETAINING, {
      checkpoint_retention: 3,
    });
    page();
    const retention = await row();
    const input = await retention.findByRole("textbox", {
      name: "Checkpoint Retention",
    });
    expect(input).toHaveValue("9");
    await vi.waitFor(() =>
      expect(input).toHaveAttribute(
        "placeholder",
        "Inherit: 3 from the environment",
      ),
    );

    fireEvent.change(input, { target: { value: "" } });
    fireEvent.click(retention.getByRole("button", { name: "Save" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecret", {
        id: "secret-id",
        clear_checkpoint_retention: true,
      }),
    );

    fireEvent.change(input, { target: { value: "4" } });
    fireEvent.click(retention.getByRole("button", { name: "Save" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenLastCalledWith("UpdateSecret", {
        id: "secret-id",
        checkpoint_retention: 4,
      }),
    );
  });

  it("names Cicada's default where the environment sets none", async () => {
    serve(SECRET, RETAINING);
    page();
    const input = await (
      await row()
    ).findByRole("textbox", { name: "Checkpoint Retention" });
    expect(input).toHaveValue("");
    await vi.waitFor(() =>
      expect(input).toHaveAttribute("placeholder", "Inherit: Cicada's default"),
    );
  });

  /** GetCoreInfo gives Cicada's default: the placeholder names it. */
  it("names Cicada's default by its count", async () => {
    for (const [count, placeholder] of [
      [10, "Inherit: 10 (Cicada's default)"],
      [0, "Inherit: keeps every checkpoint (Cicada's default)"],
    ] as const) {
      serve(SECRET, RETAINING);
      const reads = mocks.read.getMockImplementation()!;
      mocks.read.mockImplementation(async (type, params) =>
        type === "GetCoreInfo"
          ? { title: "Cicada", default_checkpoint_retention: count }
          : reads(type, params),
      );
      const { unmount } = page();
      const input = await (
        await row()
      ).findByRole("textbox", { name: "Checkpoint Retention" });
      await vi.waitFor(() =>
        expect(input).toHaveAttribute("placeholder", placeholder),
      );
      unmount();
    }
  });

  /** Without `checkpoint:delete` in the environment, a writer may
   * only keep every checkpoint: another count, or the clear, would let
   * the next writes remove checkpoints (Core answers 403). */
  it("offers only 0 (keep all) to a writer without checkpoint:delete, saying why", async () => {
    serve({ ...SECRET, checkpoint_retention: 9 }, ALL_SECRET, {
      checkpoint_retention: 3,
    });
    page();
    const retention = await row();
    // Once the environment's capabilities are known.
    expect(
      await retention.findByText(
        "Only 0 (keep all) can be set here: another count, or inheriting, takes checkpoint:delete.",
      ),
    ).toBeInTheDocument();
    expect(retention.getByText("9")).toBeInTheDocument();
    expect(retention.queryByRole("textbox")).toBeNull();
    expect(retention.queryByRole("button", { name: "Save" })).toBeNull();

    fireEvent.click(retention.getByRole("button", { name: "Keep all" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecret", {
        id: "secret-id",
        checkpoint_retention: 0,
      }),
    );
  });

  it("offers nothing more once the secret keeps every checkpoint", async () => {
    serve({ ...SECRET, checkpoint_retention: 0 }, ALL_SECRET);
    page();
    const retention = await row();
    await retention.findByText(/^Only 0 \(keep all\) can be set here/);
    expect(retention.getByText("0 (keep all)")).toBeInTheDocument();
    expect(retention.queryByRole("button", { name: "Keep all" })).toBeNull();
    expect(retention.queryByRole("textbox")).toBeNull();
  });

  it("leaves the count to secret:update", async () => {
    const { SecretList, SecretRead } = Types.Capability;
    serve(SECRET, [SecretList, SecretRead], { checkpoint_retention: 3 });
    page();
    const retention = await row();
    expect(
      await retention.findByText("Inherit: 3 from the environment"),
    ).toBeInTheDocument();
    expect(retention.queryByRole("textbox")).toBeNull();
    expect(retention.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("takes no edit while the secret is archived", async () => {
    serve({
      ...SECRET,
      archived: "2026-10-07T10:00:00Z",
      checkpoint_retention: 9,
    });
    page();
    const retention = await row();
    expect(retention.getByText("9")).toBeInTheDocument();
    expect(retention.queryByRole("textbox")).toBeNull();
  });
});

describe("SecretPage archived", () => {
  it("is view only, offering the restore", async () => {
    serve({ ...SECRET, archived: "2026-10-07T10:00:00Z" });
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    expect(
      await screen.findByText("Archived: restore it first to edit it"),
    ).toBeInTheDocument();
    // The environment is writable: the restore is offered, the edits
    // are not (Core refuses them until the restore).
    const restore = await screen.findByRole("button", { name: "Restore" });
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Move Secret" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).toBeNull();

    fireEvent.click(restore);
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RestoreSecret", {
        id: "secret-id",
      }),
    );
  });
});

describe("SecretPage capabilities", () => {
  const {
    SecretList,
    SecretRead,
    SecretUpdate,
    SecretRename,
    SecretMove,
    SecretDelete,
    SecretRestore,
  } = Types.Capability;
  const page = () =>
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });

  it("shows a reader the value, view only", async () => {
    serve(SECRET, [SecretList, SecretRead]);
    page();
    expect(await screen.findByTestId("editor")).toHaveTextContent(
      "postgres://db",
    );
    expect(mocks.read).toHaveBeenCalledWith("GetSecret", { id: "secret-id" });
    expect(await screen.findByText("View only")).toBeInTheDocument();
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
  });

  /** Write does not imply read: the editor starts empty, a new value
   * replaces the hidden one. */
  it("lets an updater replace the value unseen", async () => {
    serve(SECRET, [SecretList, SecretUpdate]);
    page();
    expect(
      await screen.findByRole("button", { name: "Reset" }),
    ).toBeInTheDocument();
    expect(screen.getByTestId("editor")).toBeEmptyDOMElement();
    // The value is never read; the key listing says it is loaded, so
    // the envelope rotates.
    expect(
      await screen.findByRole("button", { name: "Rotate Envelope" }),
    ).toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith("GetSecret", expect.anything());
    // Renaming takes secret:rename, moving secret:move, deleting
    // secret:delete.
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Move Secret" }),
    ).not.toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
  });

  it("offers the rename alone with secret:rename", async () => {
    serve(SECRET, [SecretList, SecretRead, SecretRename]);
    page();
    await rename("DB_URI");
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecret", {
        id: "secret-id",
        name: "DB_URI",
      }),
    );
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Move Secret" }),
    ).not.toBeInTheDocument();
  });

  it("offers the move alone with secret:move and secret:read", async () => {
    serve(SECRET, [SecretList, SecretRead, SecretMove]);
    page();
    fireEvent.click(await screen.findByRole("button", { name: "Environment" }));
    fireEvent.click(screen.getByRole("button", { name: "Move Secret" }));
    await vi.waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateSecret", {
        id: "secret-id",
        environment: OTHER_ENVIRONMENT,
      }),
    );
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
  });

  /** A move hands the value to the other environment's readers: it
   * takes secret:read here too. */
  it("offers no move with secret:move alone", async () => {
    serve(SECRET, [SecretList, SecretMove]);
    page();
    expect(await screen.findByText("View only")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Move Secret" }),
    ).not.toBeInTheDocument();
  });

  it("hides the value from a client that only lists", async () => {
    serve(SECRET, [SecretList]);
    page();
    expect(
      await screen.findByText(/The value stays hidden/),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    // The metadata shows: the name, the environment.
    expect(screen.getAllByText("DB_URL").length).toBeGreaterThan(0);
    expect(screen.getAllByText("app/prod").length).toBeGreaterThan(0);
    expect(mocks.read).toHaveBeenCalledWith("GetSecretInfo", {
      id: "secret-id",
    });
    expect(mocks.read).not.toHaveBeenCalledWith("GetSecret", expect.anything());
    // Nothing to rotate unseen without secret:update.
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
  });

  /** The key listing tells a client that does not read the value
   * whether the key is loaded. */
  it("tells a client that does not read the value its key is not loaded", async () => {
    serve(SECRET, [SecretList, SecretUpdate]);
    const reads = mocks.read.getMockImplementation()!;
    mocks.read.mockImplementation(async (type, params) =>
      type === "ListEncryptionKeys"
        ? [{ ...MEMORY_KEY, initialized: false }]
        : reads(type, params),
    );
    page();
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith("GetSecret", expect.anything());
  });

  it("offers the delete with secret:delete", async () => {
    serve(SECRET, [SecretList, SecretRead, SecretDelete]);
    page();
    await screen.findByText("View only");
    await vi.waitFor(() =>
      expect(document.querySelector("[class*='lucide-trash']")).not.toBeNull(),
    );
  });

  /** Deleting an archived secret is for good: it takes secret:purge,
   * not secret:delete. */
  it("leaves the permanent delete to secret:purge", async () => {
    serve({ ...SECRET, archived: "2026-10-07T10:00:00Z" }, [
      SecretList,
      SecretRead,
      SecretDelete,
      SecretRestore,
    ]);
    page();
    expect(
      await screen.findByRole("button", { name: "Restore" }),
    ).toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
  });

  it("offers no restore without secret:restore", async () => {
    serve({ ...SECRET, archived: "2026-10-07T10:00:00Z" }, [
      SecretList,
      SecretRead,
      SecretDelete,
    ]);
    page();
    await screen.findByText("Archived: restore it first to edit it");
    expect(
      screen.queryByRole("button", { name: "Restore" }),
    ).not.toBeInTheDocument();
  });
});

const MEMORY_KEY = {
  id: "k1",
  name: "key-one",
  kind: "Memory",
  initialized: false,
};

/** Core's answer to GetSecret / FindSecret while the secret's key
 * awaits initialization: a 409, never the secret without its value. */
const AWAITS_KEY = {
  status: 409,
  result: {
    error:
      "Encryption key 'key-one' awaits initialization: the value of secret 'DB_URL' cannot be read until it is initialized",
    trace: ["Encryption key not initialized"],
  },
};

describe("SecretPage missing key", () => {
  /** A member's reads: the value's answer by `getSecret`, the
   * client's grants (GetMyAccess) `grants`. */
  function serveMember(
    grants: { capability: string; all: boolean; ids: string[] }[],
    getSecret: () => Promise<unknown> = async () => {
      throw AWAITS_KEY;
    },
  ) {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetMyAccess":
          return { admin: false, grants };
        case "GetSecretInfo":
          return info(SECRET);
        case "GetSecret":
          return getSecret();
        case "GetEnvironment":
          return {
            id: "prod-id",
            name: "prod",
            path: "app/prod",
            capabilities: ALL_SECRET,
          };
        case "ListEncryptionKeys":
          return [MEMORY_KEY];
        case "GetEncryptionKey":
          return MEMORY_KEY;
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
  }
  const LIST_KEYS = [
    { capability: "encryption_key:list", all: true, ids: [] as string[] },
  ];

  it("tells a member an admin has to initialize the Memory key", async () => {
    serveMember(LIST_KEYS);
    expect(
      await screen.findByText(/takes encryption_key:initialize on it/),
    ).toBeInTheDocument();
    // Core would refuse the material: nobody else is asked for it.
    expect(
      screen.queryByRole("button", { name: "Initialize Encryption Key" }),
    ).not.toBeInTheDocument();
  });

  /** Core's 409 is the key's state, as for a file: the notice, never
   * an empty value a writer could save over the real one. */
  it("shows a writer the missing key for Core's 409, never an empty value", async () => {
    serveMember(LIST_KEYS);
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toHaveTextContent(/key key-one$/);
    expect(mocks.read).toHaveBeenCalledWith("GetSecret", { id: "secret-id" });
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    // Neither the error's text nor a value to diff against: the
    // value's Save stays disabled, nothing to rotate.
    expect(screen.queryByText(/cannot be read until/)).not.toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Save" })[0]).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
  });

  /** ListEncryptionKeys takes `encryption_key:list` (the base role
   * holds none): the notice keeps the name the secret carries. */
  it("names the key from the secret without encryption_key:list", async () => {
    serveMember([]);
    expect(
      await screen.findByText(/Failed to read data: missing encryption key/),
    ).toHaveTextContent(/key key-one$/);
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {});
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEncryptionKeys",
      expect.anything(),
    );
  });
});

describe("SecretPage failed read", () => {
  /** Core answers a read of a value whose key fails to load (an
   * unreachable KMS) with an error, not an empty value. */
  const UNREACHABLE = {
    status: 503,
    result: { error: "Failed to reach the KMS", trace: ["timed out"] },
  };

  it("shows the error, never an empty value, and saves nothing over it", async () => {
    serve();
    mocks.read.mockImplementation(
      ((reads) => async (type: string, params: unknown) => {
        if (type === "GetSecret") throw UNREACHABLE;
        return reads(type, params);
      })(mocks.read.getMockImplementation()!),
    );
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    expect(
      await screen.findByText("Failed to reach the KMS | timed out"),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    // A writer has no value to diff a new one against (the value's
    // Save, the retention's comes below it).
    expect(screen.getAllByRole("button", { name: "Save" })[0]).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/missing encryption key/)).toBeNull();
  });

  /** The value tells a reader its key's state: no listing read. */
  it("reads no key listing for a value it reads", async () => {
    serve();
    renderApp(<SecretPage />, {
      path: "/secrets/:secret",
      at: "/secrets/secret-id",
    });
    expect(await screen.findByTestId("editor")).toHaveTextContent(
      "postgres://db",
    );
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEncryptionKeys",
      expect.anything(),
    );
  });
});
