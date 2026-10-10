import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateUser from "./user";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  superAdmin: { value: false },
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
        admin: true,
        super_admin: mocks.superAdmin.value,
      }),
    }),
  };
});

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey("test-user", "create-user-draft-v1");

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.superAdmin.value = false;
});

async function openForm() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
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
      screen.getByText(/^Without one the user cannot log in:/),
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
        super_admin: false,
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

  it("refuses a confirmation which doesn't match", async () => {
    await openForm();
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "hunter22" },
    });
    await waitFor(() => expect(submit()).toBeDisabled());
  });

  it("leaves the admin flags to super admins", async () => {
    await openForm();
    // Wait for the signed in user to load.
    await waitFor(() => expect(mocks.read).toHaveBeenCalled());
    expect(screen.queryByText("Admin")).not.toBeInTheDocument();
    expect(screen.queryByText("Super Admin")).not.toBeInTheDocument();
  });

  it("offers the admin flags to a super admin", async () => {
    mocks.superAdmin.value = true;
    await openForm();
    expect(await screen.findByText("Admin")).toBeInTheDocument();
    expect(screen.getByText("Super Admin")).toBeInTheDocument();
  });
});

describe("CreateUser admin switches", () => {
  it.each(["Admin", "Super Admin"])(
    "%s: Enter flips it, keeping the focus, not submitting",
    async (name) => {
      mocks.superAdmin.value = true;
      await openForm();
      const toggle = await screen.findByRole("switch", { name });
      toggle.focus();
      // Handled: no implicit submit of the form.
      expect(fireEvent.keyDown(toggle, { key: "Enter" })).toBe(false);
      expect(screen.getByRole("switch", { name })).toBeChecked();
      expect(screen.getByRole("switch", { name })).toHaveFocus();
      fireEvent.keyDown(document.activeElement!, { key: "Enter" });
      expect(screen.getByRole("switch", { name })).not.toBeChecked();
      expect(mocks.write).not.toHaveBeenCalled();
    },
  );

  it("sends what Enter set", async () => {
    mocks.superAdmin.value = true;
    await openForm();
    fireEvent.keyDown(await screen.findByRole("switch", { name: "Admin" }), {
      key: "Enter",
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateUser",
        expect.objectContaining({ admin: true, super_admin: false }),
      ),
    );
  });

  it("lets Escape on a switch close the form", async () => {
    mocks.superAdmin.value = true;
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
    mocks.superAdmin.value = true;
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
        super_admin: false,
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

  it("never sends a restored draft's admin flags for a plain admin, who can't see them", async () => {
    // A super admin's draft, reopened once demoted (or the browser's
    // account changed hands): the switches are hidden, so a flag
    // could neither be seen nor turned off.
    localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        username: "someone",
        password: "",
        passwordConfirm: "",
        groups: [],
        cidr_whitelist: [],
        admin: true,
        super_admin: true,
        enabled: true,
      }),
    );
    await openForm();
    await waitFor(() => expect(mocks.read).toHaveBeenCalled());
    expect(screen.queryByRole("switch", { name: "Admin" })).toBeNull();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateUser",
        expect.objectContaining({ admin: false, super_admin: false }),
      ),
    );
  });
});
