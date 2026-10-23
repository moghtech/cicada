import { draftStorageKey } from "@/lib/drafts";
import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Route, Routes, useParams } from "react-router-dom";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreatePolicy from "./index";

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

/** A team lead: policies of its managed groups alone. */
const lead = (managed: string[] | "all") => ({
  admin: false,
  grants: [
    {
      capability: "policy:create",
      all: managed === "all",
      ids: managed === "all" ? [] : managed,
    },
  ],
});

/** The policy page a create leaves for, by the id in its path. */
function PolicyStub() {
  const { policy } = useParams();
  return <p>the policy page {policy}</p>;
}

/** Opens the form, the client holding `access` (an admin by
 * default), beside the page of the policy it creates. Resolves once
 * the access is in: with the "All users" switch it brings a client
 * holding policy:create on every group (`allUsers`, the default).
 * Returns the name input. */
async function openForm(access: unknown = ADMIN, { allUsers = true } = {}) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetMyAccess":
        return access;
      default:
        return [];
    }
  });
  mocks.write.mockResolvedValue({ id: "pol-new", name: "ops" });
  renderApp(
    <Routes>
      <Route path="/" element={<CreatePolicy />} />
      <Route path="/policies/:policy" element={<PolicyStub />} />
    </Routes>,
    { path: "/*" },
  );
  fireEvent.click(screen.getByRole("button", { name: "Create Policy" }));
  const name = await screen.findByLabelText(/^Name/);
  if (allUsers) await screen.findByRole("switch", { name: /^All users/ });
  return name;
}

/** The "All users" switch, by its label (its badge follows in the
 * name). */
const allSwitch = () => screen.getByRole("switch", { name: /^All users/ });
const queryAllSwitch = () =>
  screen.queryByRole("switch", { name: /^All users/ });

/** The form's own submit button, under the one opening it. */
const submitButton = () =>
  screen.getAllByRole("button", { name: "Create Policy" }).at(-1)!;
const submit = () => fireEvent.click(submitButton());

/** Picks the group `name` in the groups selector: free-form, it
 * takes input only while focused. */
function pickGroup(name: string) {
  const groups = screen.getByRole("combobox", { name: "Groups" });
  groups.focus();
  fireEvent.change(groups, { target: { value: name } });
  fireEvent.keyDown(groups, { key: "Enter" });
}

describe("CreatePolicy", () => {
  it("creates the policy by its name and groups, then opens its page", async () => {
    const name = await openForm();
    expect(
      screen.getByText(
        /Its roles, capabilities and scopes are set on its page/,
      ),
    ).toBeInTheDocument();
    // Named first.
    expect(submitButton()).toBeDisabled();
    fireEvent.change(name, { target: { value: "ops" } });
    pickGroup("ops");
    await waitFor(() => expect(submitButton()).toBeEnabled());
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreatePolicy", {
        name: "ops",
        enabled: true,
        groups: ["ops"],
      }),
    );
    // Its grants are set on its page.
    expect(
      await screen.findByText("the policy page pol-new"),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText(/^Name/)).not.toBeInTheDocument();
  });

  it('sends "*" alone for every user', async () => {
    fireEvent.change(await openForm(), { target: { value: "everyone" } });
    fireEvent.keyDown(allSwitch(), { key: "Enter" });
    expect(screen.getByPlaceholderText("All users")).toBeDisabled();
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreatePolicy", {
        name: "everyone",
        enabled: true,
        groups: ["*"],
      }),
    );
  });

  it("brings back the picked groups when All users goes off", async () => {
    await openForm();
    pickGroup("ops");
    fireEvent.click(allSwitch());
    fireEvent.click(allSwitch());
    expect(screen.getByRole("combobox", { name: "Groups" })).toBeEnabled();
    expect(screen.getByText("ops")).toBeInTheDocument();
  });
});

describe("CreatePolicy managed groups", () => {
  it("offers a member its managed groups alone, without all users", async () => {
    fireEvent.change(
      await openForm(lead(["payments", "billing"]), { allUsers: false }),
      { target: { value: "payments-readers" } },
    );
    expect(queryAllSwitch()).toBeNull();
    expect(
      screen.getByText(
        /^Select groups which gain access by this policy, among the groups you manage\./,
      ),
    ).toBeInTheDocument();
    const groups = screen.getByRole("combobox", { name: "Groups" });
    fireEvent.click(groups);
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["billing", "payments"]);
    // A policy of no group takes policy:create on every group.
    expect(submitButton()).toBeDisabled();
    fireEvent.click(screen.getByRole("option", { name: "payments" }));
    await waitFor(() => expect(submitButton()).toBeEnabled());
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreatePolicy", {
        name: "payments-readers",
        enabled: true,
        groups: ["payments"],
      }),
    );
  });

  it("offers all users with policy:create on every group", async () => {
    fireEvent.change(await openForm(lead("all")), {
      target: { value: "everyone" },
    });
    fireEvent.keyDown(allSwitch(), { key: "Enter" });
    submit();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({ groups: ["*"] }),
      ),
    );
  });

  /** A draft kept from a session with more access (or another tab)
   * may hold every user: the switch shows to turn it off. */
  it("lets a draft's all users go, holding the submit until a group is picked", async () => {
    localStorage.setItem(
      draftStorageKey("test-user", "create-policy-draft-v4"),
      JSON.stringify({ name: "everyone", groups: ["*"] }),
    );
    await openForm(lead(["payments"]));
    expect(allSwitch()).toBeChecked();
    expect(submitButton()).toBeDisabled();
    fireEvent.click(allSwitch());
    // Off, it is not offered again.
    expect(queryAllSwitch()).toBeNull();
    expect(submitButton()).toBeDisabled();
    fireEvent.click(screen.getByRole("combobox", { name: "Groups" }));
    fireEvent.click(await screen.findByRole("option", { name: "payments" }));
    await waitFor(() => expect(submitButton()).toBeEnabled());
  });
});

describe("CreatePolicy all users switch", () => {
  it("Enter flips it, keeping the focus, not submitting", async () => {
    fireEvent.change(await openForm(), { target: { value: "everyone" } });
    allSwitch().focus();
    // Handled: no implicit submit of the form.
    expect(fireEvent.keyDown(allSwitch(), { key: "Enter" })).toBe(false);
    expect(allSwitch()).toBeChecked();
    // The selector gives way to "All users".
    expect(screen.getByPlaceholderText("All users")).toBeDisabled();
    // Still the focused element: a second Enter reaches it.
    expect(allSwitch()).toHaveFocus();
    fireEvent.keyDown(document.activeElement!, { key: "Enter" });
    expect(allSwitch()).not.toBeChecked();
    expect(screen.getByPlaceholderText("Select groups")).toBeEnabled();
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("lets Escape on it close the form", async () => {
    await openForm();
    allSwitch().focus();
    fireEvent.keyDown(allSwitch(), { key: "Escape" });
    await waitFor(() =>
      expect(screen.queryByLabelText(/^Name/)).not.toBeInTheDocument(),
    );
  });
});
