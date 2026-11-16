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
 * `encryption_key:attach` on `attach` (every key by default). */
function serveKeys(attach: "all" | string[] = "all", keys: object[] = KEYS) {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetMyAccess":
        return {
          admin: false,
          grants: [
            {
              capability: "encryption_key:attach",
              all: attach === "all",
              ids: attach === "all" ? [] : attach,
            },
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

  /** Core's default without a flagged key: the most recently
   * created one (the Default key archived drops its flag). */
  it("picks the newest key while none is flagged default, as Core does", async () => {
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
    expect(await screen.findByText("k3")).toBeInTheDocument();
  });

  it("picks the first option with 'first'", async () => {
    serveKeys();
    renderApp(<Picker autoSelect="first" />);
    expect(await screen.findByText("k1")).toBeInTheDocument();
  });

  /** Picking a key references it: only the keys the client may
   * attach are options. */
  it("picks among the keys the client may attach", async () => {
    serveKeys(["k1"]);
    renderApp(<Picker autoSelect="default" />);
    expect(await screen.findByText("k1")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^Key/ }));
    expect(
      await screen.findByRole("option", { name: /key-one/ }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /key-two/ })).toBeNull();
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
