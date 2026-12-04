import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateDevice from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
  /** The groups `device:create` reaches for a member (GetMyAccess). */
  managed: ["ops", "dev"],
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store: the
  // form's draft is the signed in user's.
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

// A throwaway Ed25519 pair (the example key of RFC 8410).
const PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
// The fingerprint of its post-quantum key: Periphery logs
// `Public Key: <public key>.<fingerprint>`.
const FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey("test-user", "create-device-draft-v1");

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  localStorage.clear();
});

async function openForm() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return {
          admin: false,
          grants: [
            { capability: "device:create", all: false, ids: mocks.managed },
          ],
        };
      case "ListGroups":
        return [{ name: "prod" }];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockResolvedValue({ id: "d1" });
  renderApp(<CreateDevice />);
  fireEvent.click(screen.getByRole("button", { name: "Create Device" }));
  fireEvent.change(await screen.findByLabelText("Name"), {
    target: { value: "web-1" },
  });
}

/** The popover's button (the first of that name: the form's submit
 * shares it while open). */
const open = () => screen.getAllByRole("button", { name: "Create Device" })[0];
/** The form's submit button. */
const submit = () =>
  screen.getAllByRole("button", { name: "Create Device" }).at(-1)!;

const publicKeyInput = () => screen.getByLabelText("Public Key");

describe("CreateDevice", () => {
  it("creates the device with its public key, a PEM reduced to its body", async () => {
    await openForm();
    fireEvent.change(publicKeyInput(), {
      target: {
        value: `-----BEGIN PUBLIC KEY-----\n${PUBLIC}\n-----END PUBLIC KEY-----`,
      },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateDevice", {
        name: "web-1",
        enabled: true,
        groups: [],
        cidr_whitelist: [],
        public_keys: [PUBLIC],
        key_max_age_secs: 0,
      }),
    );
  });

  /** Prepared with its groups and settings, the device connects
   * once a recovery key gives it its first key. */
  it("creates the device without a key, and says what it awaits", async () => {
    await openForm();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateDevice", {
        name: "web-1",
        enabled: true,
        groups: [],
        cidr_whitelist: [],
        public_keys: [],
        key_max_age_secs: 0,
      }),
    );
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message:
          "Created device. Give it a recovery key on its page to connect.",
        color: "green",
      }),
    );
  });

  it("creates the device with its key enrolled, as Periphery logs it", async () => {
    await openForm();
    expect(
      screen.getByText(/with the fingerprint of its post-quantum key/),
    ).toBeVisible();
    fireEvent.change(publicKeyInput(), {
      target: { value: `${PUBLIC}.${FINGERPRINT}` },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateDevice",
        expect.objectContaining({ public_keys: [`${PUBLIC}.${FINGERPRINT}`] }),
      ),
    );
  });

  it("refuses a malformed fingerprint, saying where the right one is", async () => {
    await openForm();
    fireEvent.change(publicKeyInput(), {
      target: { value: `${PUBLIC}.${FINGERPRINT.slice(0, 40)}` },
    });
    // Shown as the key is pasted: the disabled button can't submit.
    expect(
      await screen.findByText(
        /Paste the whole Public Key the device logs when it starts/,
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();
    fireEvent.submit(submit().closest("form")!);
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("refuses a private key pasted as the public key", async () => {
    await openForm();
    fireEvent.change(publicKeyInput(), { target: { value: PRIVATE } });
    await waitFor(() => expect(submit()).toBeDisabled());
    fireEvent.submit(submit().closest("form")!);
    expect(
      await screen.findByText(
        /^This is a private key, which never leaves the device/,
      ),
    ).toBeVisible();
    expect(mocks.write).not.toHaveBeenCalled();
  });
});

describe("CreateDevice groups", () => {
  /** A member creates devices within its managed groups alone: the
   * picker offers them, and no new group. */
  it("offers a member its managed groups alone", async () => {
    mocks.admin = false;
    await openForm();
    fireEvent.change(publicKeyInput(), { target: { value: PUBLIC } });
    // A device of no group takes device:create on every group.
    expect(
      await screen.findByText("Pick at least one of your managed groups."),
    ).toBeInTheDocument();
    expect(submit()).toBeDisabled();
    const groups = await screen.findByRole("combobox", { name: "Groups" });
    fireEvent.click(groups);
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["dev", "ops"]);
    fireEvent.change(groups, { target: { value: "prod" } });
    expect(screen.queryByRole("option", { name: "prod" })).toBeNull();
    fireEvent.change(groups, { target: { value: "" } });
    fireEvent.click(await screen.findByRole("option", { name: "ops" }));
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateDevice",
        expect.objectContaining({ groups: ["ops"] }),
      ),
    );
  });

  /** An admin (`all`) names any group, a new one included: the
   * free-form input. */
  it("lets an admin name any group", async () => {
    await openForm();
    const groups = await screen.findByPlaceholderText(
      "Select or create groups",
    );
    // It takes input only while focused.
    groups.focus();
    fireEvent.change(groups, { target: { value: "brand-new" } });
    fireEvent.keyDown(groups, { key: "Enter" });
    fireEvent.change(publicKeyInput(), { target: { value: PUBLIC } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateDevice",
        expect.objectContaining({ groups: ["brand-new"] }),
      ),
    );
  });
});

describe("CreateDevice draft", () => {
  it("keeps the form across a close (the login prompt's page away), with a public key once it is one, never a private key", async () => {
    await openForm();
    const spy = vi.spyOn(Storage.prototype, "setItem");
    try {
      fireEvent.change(publicKeyInput(), { target: { value: PRIVATE } });
      await waitFor(() =>
        expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!)).toEqual({
          name: "web-1",
          enabled: true,
          groups: [],
          cidr_whitelist: [],
          public_key: "",
          key_max_age_secs: "0",
        }),
      );
      for (const [, value] of spy.mock.calls) {
        expect(String(value)).not.toContain(PRIVATE.slice(0, 16));
      }
    } finally {
      spy.mockRestore();
    }
    fireEvent.change(publicKeyInput(), { target: { value: PUBLIC } });
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!).public_key).toBe(
        PUBLIC,
      ),
    );

    // Closed (the dropdown unmounts) and reopened.
    fireEvent.click(open());
    fireEvent.click(open());
    expect(await screen.findByLabelText("Name")).toHaveValue("web-1");
    expect(publicKeyInput()).toHaveValue(PUBLIC);
    expect(screen.getByText("New Device")).toBeInTheDocument();

    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateDevice",
        expect.objectContaining({ name: "web-1", public_keys: [PUBLIC] }),
      ),
    );
    // Created: the draft is done with.
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).toBeNull());
  });

  it("clears the draft on its button", async () => {
    await openForm();
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).not.toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Clear draft" }));
    expect(screen.getByLabelText("Name")).toHaveValue("");
    expect(localStorage.getItem(DRAFT_KEY)).toBeNull();
  });

  it("restores neither a key which is no public key nor a key max age no longer offered", async () => {
    // A restored value is never validated until it changes: taken as
    // it stands, the key would block the form without a word, and
    // the age would be sent while the select shows nothing.
    localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        name: "web-1",
        enabled: true,
        groups: [],
        cidr_whitelist: [],
        public_key: PRIVATE,
        key_max_age_secs: "12345",
      }),
    );
    mocks.read.mockImplementation(async (type) =>
      type === "GetCoreInfo" ? { title: "Cicada" } : [],
    );
    renderApp(<CreateDevice />);
    fireEvent.click(screen.getByRole("button", { name: "Create Device" }));
    expect(await screen.findByLabelText("Name")).toHaveValue("web-1");
    expect(publicKeyInput()).toHaveValue("");
    expect(screen.getByRole("combobox", { name: "Key max age" })).toHaveValue(
      "Never",
    );
  });
});
