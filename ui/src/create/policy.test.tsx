import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreatePolicy from "./policy";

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

async function openForm() {
  mocks.read.mockImplementation(async (type) =>
    type === "GetCoreInfo" ? { title: "Cicada" } : [],
  );
  mocks.write.mockResolvedValue({});
  renderApp(<CreatePolicy />);
  fireEvent.click(screen.getByRole("button", { name: "Create Policy" }));
  return screen.findByLabelText(/^Name/);
}

/** A policy switch, by its label (its badge follows in the name). */
const policySwitch = (label: string) =>
  screen.getByRole("switch", { name: new RegExp(`^${label}`) });

describe("CreatePolicy switches", () => {
  it.each([
    "All environments",
    "Write access to secrets",
    "All filesystems",
    "Write access to filesystems",
    "All encryption keys",
  ])("%s: Enter flips it, keeping the focus, not submitting", async (label) => {
    await openForm();
    policySwitch(label).focus();
    // Handled: no implicit submit of the form.
    expect(fireEvent.keyDown(policySwitch(label), { key: "Enter" })).toBe(
      false,
    );
    expect(policySwitch(label)).toBeChecked();
    // Still the focused element: a second Enter reaches it.
    expect(policySwitch(label)).toHaveFocus();
    fireEvent.keyDown(document.activeElement!, { key: "Enter" });
    expect(policySwitch(label)).not.toBeChecked();
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("sends what Enter set, the all_* flags narrowing the form", async () => {
    fireEvent.change(await openForm(), { target: { value: "ops" } });
    fireEvent.keyDown(policySwitch("All environments"), { key: "Enter" });
    fireEvent.keyDown(policySwitch("Write access to filesystems"), {
      key: "Enter",
    });
    fireEvent.keyDown(policySwitch("All encryption keys"), { key: "Enter" });
    // The form saw it (not only the input): the environments selector
    // gives way to "All environments", the keys one likewise.
    expect(screen.getByPlaceholderText("All environments")).toBeDisabled();
    expect(screen.getByPlaceholderText("All encryption keys")).toBeDisabled();
    expect(screen.getByPlaceholderText("Select filesystems")).toBeEnabled();

    const submit = screen
      .getAllByRole("button", { name: "Create Policy" })
      .at(-1)!;
    fireEvent.click(submit);
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreatePolicy",
        expect.objectContaining({
          name: "ops",
          all_environments: true,
          secret_write: false,
          all_filesystems: false,
          filesystem_write: true,
          encryption_keys: [],
          all_encryption_keys: true,
        }),
      ),
    );
  });

  it("lets Escape on a switch close the form", async () => {
    await openForm();
    policySwitch("All environments").focus();
    fireEvent.keyDown(policySwitch("All environments"), { key: "Escape" });
    await waitFor(() =>
      expect(screen.queryByLabelText(/^Name/)).not.toBeInTheDocument(),
    );
  });
});
