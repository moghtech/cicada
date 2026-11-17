import { installDomShims, renderApp } from "@/test/render";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import ResourceSelector from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return { ...actual, CicadaClient: () => ({ read: mocks.read }) };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

const KEYS = [
  { id: "k1", name: "key-one", initialized: true, default: false },
  { id: "k2", name: "key-two", initialized: true, default: true },
];

/** Serves the encryption keys, the client holding
 * `encryption_key:attach` on `attach` and `encryption_key:list` on
 * `list` (every key by default). */
function serveKeys(
  attach: "all" | string[] = "all",
  keys: object[] = KEYS,
  list: "all" | string[] = "all",
) {
  const grant = (capability: string, on: "all" | string[]) => ({
    capability,
    all: on === "all",
    ids: on === "all" ? [] : on,
  });
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetMyAccess":
        return {
          admin: false,
          grants: [
            grant("encryption_key:attach", attach),
            grant("encryption_key:list", list),
          ],
        };
      case "ListEncryptionKeys":
        return keys;
      case "GetEncryptionKey":
        return (keys as { id: string }[]).find(
          (key) => key.id === (params as { id: string }).id,
        );
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

describe("ResourceSelector", () => {
  it("is named by its label and value, and described by its description", async () => {
    serveKeys();
    renderApp(
      <>
        <ResourceSelector
          type="EncryptionKey"
          label="Credential Encryption Key"
          description="Encrypts the provider's credential."
          selected="k1"
          clearable
        />
        <ResourceSelector
          type="EncryptionKey"
          label="Bootstrap Key"
          selected={undefined}
        />
      </>,
    );
    const credential = await screen.findByRole("button", {
      name: "Credential Encryption Key key-one",
    });
    expect(credential).toHaveAccessibleDescription(
      "Encrypts the provider's credential.",
    );
    // Two pickers of the same type read apart.
    expect(
      screen.getByRole("button", {
        name: "Bootstrap Key Select encryption key",
      }),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Clear selection" }),
      ).toBeEnabled(),
    );
  });
});

describe("ResourceSelector clear button", () => {
  it("is a button of its own beside the target, not inside it", async () => {
    serveKeys();
    const onSelect = vi.fn();
    renderApp(
      <ResourceSelector
        type="EncryptionKey"
        label="Key"
        selected="k1"
        onSelect={onSelect}
        clearable
      />,
    );
    const target = await screen.findByRole("button", { name: "Key key-one" });
    const clear = screen.getByRole("button", { name: "Clear selection" });
    // No interactive element nested in another (invalid, and read
    // oddly): a keyboard target with a name of its own.
    expect(target).not.toContainElement(clear);
    await waitFor(() => expect(clear).toBeEnabled());
    fireEvent.click(clear);
    expect(onSelect).toHaveBeenCalledWith("");
    // Clearing doesn't open the options.
    expect(screen.getByPlaceholderText("Search")).not.toBeVisible();
  });

  it("has nothing to clear while nothing is selected", async () => {
    serveKeys();
    renderApp(
      <ResourceSelector
        type="EncryptionKey"
        label="Key"
        selected={undefined}
        clearable
      />,
    );
    await screen.findByRole("button", { name: "Key Select encryption key" });
    expect(
      screen.getByRole("button", { name: "Clear selection" }),
    ).toBeDisabled();
  });
});

describe("ResourceSelector auto selection", () => {
  /** A selector whose selection lives here, as a form's does. */
  function Picker({ autoSelect }: { autoSelect: "first" | "default" }) {
    const [selected, setSelected] = useState<string | undefined>(undefined);
    picked = setSelected;
    return (
      <>
        <ResourceSelector
          type="EncryptionKey"
          label="Key"
          selected={selected}
          onSelect={setSelected}
          autoSelect={autoSelect}
        />
        <output>{selected ?? "none"}</output>
      </>
    );
  }
  let picked: (id: string | undefined) => void;

  it("picks the key flagged default, not the first one", async () => {
    serveKeys();
    renderApp(<Picker autoSelect="default" />);
    expect(await screen.findByText("k2")).toBeInTheDocument();
  });

  /** Core's default without a flagged key: the oldest active key
   * (decision D-C5: creating a key never moves it; the Default key
   * archived drops its flag), even one awaiting initialization. */
  it("picks the oldest key while none is flagged default, as Core does", async () => {
    serveKeys("all", [
      {
        id: "k1",
        name: "dev-db",
        initialized: true,
        created_at: "2026-09-01T10:00:00Z",
      },
      {
        id: "k3",
        name: "prod",
        initialized: true,
        created_at: "2026-10-01T10:00:00Z",
      },
      {
        id: "k2",
        name: "mem",
        initialized: false,
        created_at: "2026-08-01T10:00:00Z",
      },
    ]);
    renderApp(<Picker autoSelect="default" />);
    expect(await screen.findByText("k2")).toBeInTheDocument();
  });

  /** Core orders by `created_at` to the microsecond, then by id: two
   * keys made within one millisecond, or at once, still pick as Core
   * does. */
  it("tells keys made within a millisecond apart, then goes by id", async () => {
    serveKeys("all", [
      { id: "k4", name: "b", created_at: "2026-09-01T10:00:00.0002Z" },
      { id: "k5", name: "a", created_at: "2026-09-01T10:00:00.000150Z" },
      { id: "k9", name: "c", created_at: "2026-09-01T10:00:01Z" },
    ]);
    renderApp(<Picker autoSelect="default" />);
    expect(await screen.findByText("k5")).toBeInTheDocument();
  });

  it("goes by id between keys made at once", async () => {
    serveKeys("all", [
      { id: "k7", name: "a", created_at: "2026-09-01T10:00:00.5Z" },
      { id: "k6", name: "b", created_at: "2026-09-01T10:00:00.500Z" },
    ]);
    renderApp(<Picker autoSelect="default" />);
    expect(await screen.findByText("k6")).toBeInTheDocument();
  });

  /** A client listing some keys alone cannot tell the oldest of them
   * from Core's default (an older key it does not list would be):
   * nothing is picked, and the form's create sends no key. */
  it("picks nothing while the client lists some keys alone and none is flagged", async () => {
    serveKeys(
      "all",
      [
        { id: "k1", name: "dev-db", created_at: "2026-09-01T10:00:00Z" },
        { id: "k3", name: "prod", created_at: "2026-10-01T10:00:00Z" },
      ],
      ["k1", "k3"],
    );
    renderApp(<Picker autoSelect="default" />);
    const target = await screen.findByRole("button", {
      name: "Key Default key",
    });
    await waitFor(() => expect(target).toBeEnabled());
    fireEvent.click(target);
    expect(
      await screen.findByRole("option", { name: /dev-db/ }),
    ).toBeInTheDocument();
    expect(screen.getByText("none")).toBeInTheDocument();
  });

  it("picks the first option with 'first'", async () => {
    serveKeys();
    renderApp(<Picker autoSelect="first" />);
    expect(await screen.findByText("k1")).toBeInTheDocument();
  });

  /** Picking a key references it: only the keys the client may
   * attach are options. Core's default needs no attach when no key is
   * sent: where the client may not attach it, nothing is picked (any
   * other key would be sent in its place), and the selector names the
   * default Core takes. */
  it("picks nothing where the client may not attach Core's default, and names it", async () => {
    serveKeys(["k1"]);
    renderApp(<Picker autoSelect="default" />);
    const target = await screen.findByRole("button", {
      name: "Key Default key: key-two",
    });
    await waitFor(() => expect(target).toBeEnabled());
    fireEvent.click(target);
    expect(
      await screen.findByRole("option", { name: /key-one/ }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /key-two/ })).toBeNull();
    expect(screen.getByText("none")).toBeInTheDocument();
    // The client may still pick the key it may attach.
    fireEvent.click(screen.getByRole("option", { name: /key-one/ }));
    expect(await screen.findByText("k1")).toBeInTheDocument();
  });

  it("picks again once the selection empties (a cleared draft)", async () => {
    serveKeys();
    renderApp(<Picker autoSelect="default" />);
    await screen.findByText("k2");
    act(() => picked(""));
    expect(await screen.findByText("k2")).toBeInTheDocument();
  });
});

describe("ResourceSelector users", () => {
  const USERS = [
    { id: "user_ann", username: "ann", enabled: true, admin: true },
    { id: "user_ben", username: "ben", enabled: false, admin: false },
  ];

  /** Users are named by their username, which the search matches. */
  it("offers users by username, and resolves the pick by id", async () => {
    mocks.read.mockImplementation(async (type, params) => {
      switch (type) {
        case "GetMyAccess":
          return { admin: true, grants: [] };
        case "ListUsers":
          return USERS;
        case "GetUser":
          return USERS.find(
            (user) => user.id === (params as { id: string }).id,
          );
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    const onSelect = vi.fn();
    renderApp(
      <ResourceSelector
        type="User"
        label="Target"
        selected="user_ben"
        onSelect={onSelect}
      />,
    );
    const target = await screen.findByRole("button", { name: "Target ben" });
    await waitFor(() => expect(target).toBeEnabled());
    fireEvent.click(target);
    const ann = await screen.findByRole("option", { name: /ann/ });
    // An admin is marked.
    expect(ann).toHaveTextContent("annAdmin");
    fireEvent.click(ann);
    expect(onSelect).toHaveBeenCalledWith("user_ann");
    expect(mocks.read).toHaveBeenCalledWith("ListUsers", {
      terms: [],
      limit: 10,
    });
  });
});
