import { CAPABILITIES, CUSTOM_ROLE, ROLES } from "@/test/catalog";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateRole from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
    CicadaClient: () => ({ read: mocks.read, write: mocks.write }),
  };
});

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
});

/** An admin's access: every capability on everything. */
const ADMIN = { admin: true, grants: [] };

/** Opens the form once the catalogs are in, the client holding
 * `access` (an admin by default). Returns the name input. */
async function openForm(access: unknown = ADMIN) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetMyAccess":
        return access;
      case "ListRoles":
        return [...ROLES, CUSTOM_ROLE];
      case "ListCapabilities":
        return CAPABILITIES;
      default:
        return [];
    }
  });
  mocks.write.mockResolvedValue(CUSTOM_ROLE);
  renderApp(<CreateRole />);
  fireEvent.click(screen.getByRole("button", { name: "Create Role" }));
  const name = await screen.findByLabelText(/^Name/);
  // The catalog in: the editor lists it, opened to wait for it and
  // closed again.
  fireEvent.click(screen.getByRole("button", { name: "Edit capabilities" }));
  await screen.findByRole("checkbox", { name: "secret:read" });
  await done();
  return name;
}

/** The capabilities editor, opened by its Edit button if it is not. */
function editor() {
  const open = screen.queryByRole("dialog", { name: "Capabilities" });
  if (open) return within(open);
  fireEvent.click(screen.getByRole("button", { name: "Edit capabilities" }));
  return within(screen.getByRole("dialog", { name: "Capabilities" }));
}

/** A capability's checkbox, in the editor. */
const checkbox = (name: string) => editor().getByRole("checkbox", { name });

/** Closes the editor, if it shows. */
async function done() {
  const open = screen.queryByRole("dialog", { name: "Capabilities" });
  if (!open) return;
  fireEvent.click(within(open).getByRole("button", { name: "Done" }));
  await waitFor(() =>
    expect(
      screen.queryByRole("dialog", { name: "Capabilities" }),
    ).not.toBeInTheDocument(),
  );
}

/** The form's own submit button, under the one opening it. */
const submitButton = () =>
  screen.getAllByRole("button", { name: "Create Role" }).at(-1)!;

describe("CreateRole", () => {
  it("sends the name, description and capabilities, in catalog order", async () => {
    fireEvent.change(await openForm(), { target: { value: " pushers " } });
    fireEvent.change(screen.getByLabelText(/^Description/), {
      target: { value: "Create and update secrets." },
    });
    fireEvent.click(checkbox("secret:update"));
    fireEvent.click(checkbox("secret:create"));
    await done();
    fireEvent.click(submitButton());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateRole", {
        name: "pushers",
        description: "Create and update secrets.",
        capabilities: ["secret:create", "secret:update"],
      }),
    );
  });

  /** Policies grant a built-in role by its name: Core refuses it
   * (400), and another role's (409). */
  it("refuses a built-in role's name and a taken one as it is typed", async () => {
    const name = await openForm();
    fireEvent.change(name, { target: { value: "reader" } });
    expect(
      await screen.findByText("A built-in role has this name"),
    ).toBeInTheDocument();
    expect(submitButton()).toBeDisabled();
    fireEvent.change(name, { target: { value: "deployers" } });
    expect(
      await screen.findByText("A role of this name exists"),
    ).toBeInTheDocument();
    expect(submitButton()).toBeDisabled();
    fireEvent.change(name, { target: { value: "pushers" } });
    await waitFor(() => expect(submitButton()).toBeEnabled());
  });

  /** A role grants nothing until a policy grants it, and that policy
   * is checked then. */
  it("offers every capability, held or not", async () => {
    await openForm({
      admin: false,
      grants: [
        { capability: "role:read", all: true, ids: [] },
        { capability: "role:create", all: true, ids: [] },
      ],
    });
    await waitFor(() => expect(checkbox("secret:read")).toBeEnabled());
    expect(checkbox("encryption_key:custody")).toBeEnabled();
    expect(checkbox("user:delete")).toBeEnabled();
    // No role nests in a role.
    expect(
      editor().queryByRole("checkbox", { name: "reader" }),
    ).not.toBeInTheDocument();
  });
});
