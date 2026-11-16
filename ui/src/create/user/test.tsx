import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateUser from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The signed in user's admin flag: a user manager without it by
   * default. */
  admin: { value: false },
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
      getUser: async () => ({ id: "me", admin: mocks.admin.value }),
    }),
  };
});

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey("test-user", "create-user-draft-v1");

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin.value = false;
});

/** Opens the form for a user manager holding user:create on
 * `managed` (every group by default). */
async function openForm(managed: string[] | "all" = "all") {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return {
          admin: false,
          grants: [
            {
              capability: "user:create",
              all: managed === "all",
              ids: managed === "all" ? [] : managed,
              all_kinds: [],
            },
          ],
        };
      case "ListGroups":
        return [];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockResolvedValue({ id: "u1" });
  renderApp(<CreateUser />);
  fireEvent.click(screen.getByRole("button", { name: "Create User" }));
  fireEvent.change(await screen.findByLabelText("Username"), {
    target: { value: "someone" },
  });
}

/** The form's submit button (the popover's target shares its name). */
const submit = () =>
  screen.getAllByRole("button", { name: "Create User" }).at(-1)!;

describe("CreateUser", () => {
  it("creates a user without a password, who cannot log in", async () => {
    await openForm();
    // No external login reaches such a user (D20).
    expect(
      screen.getByText(/^Without one the user cannot log in\./),
    ).toBeVisible();
    expect(screen.queryByText(/external login provider only/)).toBeNull();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateUser", {
        username: "someone",
        password: undefined,
        groups: [],
        cidr_whitelist: [],
        admin: false,
        enabled: true,
      }),
    );
  });

  it("never sends the password confirmation", async () => {
    await openForm();
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "hunter22" },
    });
    fireEvent.change(screen.getByLabelText("Confirm password"), {
      target: { value: "hunter22" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    const [type, params] = mocks.write.mock.calls[0];
    expect(type).toBe("CreateUser");
    expect(params).toMatchObject({ password: "hunter22" });
    expect(params).not.toHaveProperty("passwordConfirm");
  });

  it.each([
    ["a trailing space", "john "],
    ["a space inside", "john smith"],
    ["an id's shape", "0123456789abcdef01234567"],
    ["over 100 characters", "a".repeat(101)],
  ])("refuses a username with %s, as Core does", async (_, username) => {
    await openForm();
    fireEvent.change(screen.getByLabelText("Username"), {
      target: { value: username },
    });
    await waitFor(() => expect(submit()).toBeDisabled());
    fireEvent.submit(submit().closest("form")!);
    expect(
      await screen.findByText(
        /^(Only alphanumeric characters|Username cannot be 24 hex|Username can be at most 100)/,
      ),
    ).toBeVisible();
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("refuses a confirmation which doesn't match", async () => {
    await openForm();
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "hunter22" },
    });
    await waitFor(() => expect(submit()).toBeDisabled());
  });

  it("leaves the admin flag to admins", async () => {
    await openForm();
    // Wait for the signed in user to load.
    await waitFor(() => expect(mocks.read).toHaveBeenCalled());
    expect(screen.queryByText("Admin")).not.toBeInTheDocument();
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
  });

  /** Core reaches a user of no group with user:create on every
   * group alone. */
  it("takes a group from a manager of some groups", async () => {
    await openForm(["ops"]);
    expect(
      await screen.findByText("Pick at least one of your managed groups."),
    ).toBeInTheDocument();
    expect(submit()).toBeDisabled();
    fireEvent.click(await screen.findByRole("combobox", { name: "Groups" }));
    fireEvent.click(await screen.findByRole("option", { name: "ops" }));
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateUser",
        expect.objectContaining({ username: "someone", groups: ["ops"] }),
      ),
    );
  });

  it("creates a user of no group with user:create on every group", async () => {
    await openForm();
    await waitFor(() => expect(submit()).toBeEnabled());
    expect(screen.queryByText(/Pick at least one group/)).toBeNull();
  });

  it("offers one admin flag to an admin", async () => {
    mocks.admin.value = true;
    await openForm();
    expect(await screen.findByText("Admin")).toBeInTheDocument();
    expect(screen.getAllByRole("switch")).toHaveLength(1);
    expect(screen.queryByText(/super admin/i)).not.toBeInTheDocument();
  });
});

describe("CreateUser admin switch", () => {
  it("flips on Enter, keeping the focus, not submitting", async () => {
    mocks.admin.value = true;
    await openForm();
    const name = "Admin";
    const toggle = await screen.findByRole("switch", { name });
    toggle.focus();
    // Handled: no implicit submit of the form.
    expect(fireEvent.keyDown(toggle, { key: "Enter" })).toBe(false);
    expect(screen.getByRole("switch", { name })).toBeChecked();
    expect(screen.getByRole("switch", { name })).toHaveFocus();
    fireEvent.keyDown(document.activeElement!, { key: "Enter" });
    expect(screen.getByRole("switch", { name })).not.toBeChecked();
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("sends what Enter set", async () => {
    mocks.admin.value = true;
    await openForm();
    fireEvent.keyDown(await screen.findByRole("switch", { name: "Admin" }), {
      key: "Enter",
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateUser",
        expect.objectContaining({ admin: true }),
      ),
    );
    expect(mocks.write.mock.calls[0][1]).not.toHaveProperty("super_admin");
  });

  it("lets Escape on a switch close the form", async () => {
    mocks.admin.value = true;
    await openForm();
    const toggle = await screen.findByRole("switch", { name: "Admin" });
    toggle.focus();
    fireEvent.keyDown(toggle, { key: "Escape" });
    await waitFor(() =>
      expect(screen.queryByLabelText("Username")).not.toBeInTheDocument(),
    );
  });
});

describe("CreateUser draft", () => {
  it("keeps the form across a close (the login prompt's page away), never the password", async () => {
    mocks.admin.value = true;
    await openForm();
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "hunter22" },
    });
    fireEvent.change(screen.getByLabelText("Confirm password"), {
      target: { value: "hunter22" },
    });
    fireEvent.keyDown(await screen.findByRole("switch", { name: "Admin" }), {
      key: "Enter",
    });
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!)).toEqual({
        username: "someone",
        password: "",
        passwordConfirm: "",
        groups: [],
        cidr_whitelist: [],
        admin: true,
        enabled: true,
      }),
    );
    expect(localStorage.getItem(DRAFT_KEY)).not.toContain("hunter22");

    // Closed (the dropdown unmounts) and reopened: the admin flag
    // held, the password is typed again.
    const open = () =>
      screen.getAllByRole("button", { name: "Create User" })[0];
    fireEvent.click(open());
    fireEvent.click(open());
    expect(await screen.findByLabelText("Username")).toHaveValue("someone");
    expect(await screen.findByRole("switch", { name: "Admin" })).toBeChecked();
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByText("New User")).toBeInTheDocument();

    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateUser",
        expect.objectContaining({
          username: "someone",
          admin: true,
          password: undefined,
        }),
      ),
    );
    // Created: the draft is done with.
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).toBeNull());
  });

  it("clears the draft on its button", async () => {
    await openForm();
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).not.toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Clear draft" }));
    expect(screen.getByLabelText("Username")).toHaveValue("");
    expect(localStorage.getItem(DRAFT_KEY)).toBeNull();
  });

  it("never sends a restored draft's admin flag for anyone but an admin, who can't see it", async () => {
    // An admin's draft, reopened once demoted (or the browser's
    // account changed hands): the switch is hidden, so the flag could
    // neither be seen nor turned off.
    localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        username: "someone",
        password: "",
        passwordConfirm: "",
        groups: [],
        cidr_whitelist: [],
        admin: true,
        enabled: true,
      }),
    );
    await openForm();
    await waitFor(() => expect(mocks.read).toHaveBeenCalled());
    expect(screen.queryByRole("switch", { name: "Admin" })).toBeNull();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateUser", {
        username: "someone",
        password: undefined,
        groups: [],
        cidr_whitelist: [],
        admin: false,
        enabled: true,
      }),
    );
  });
});
