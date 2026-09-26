import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateFilesystemProvider from "./filesystem-provider";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  superAdmin: { value: false },
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
vi.mock("mogh_auth_client", async () => ({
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
        id: "admin",
        admin: true,
        super_admin: mocks.superAdmin.value,
      }),
    }),
  };
});

/** The persisted create-form draft. */
const DRAFT_KEY = "create-filesystem-provider-draft-v2";

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.superAdmin.value = false;
  window.localStorage.clear();
});

/** Opens the form once the user (admin or super admin) is in. */
async function openForm() {
  mocks.read.mockRejectedValue(new Error("unexpected read"));
  renderApp(<CreateFilesystemProvider />);
  fireEvent.click(screen.getByRole("button", { name: "Create Provider" }));
  fireEvent.change(await screen.findByLabelText(/^Name/), {
    target: { value: "github" },
  });
  // The credential source's description names the rule until the
  // user is known to be a super admin.
  if (mocks.superAdmin.value) {
    await waitFor(() =>
      expect(screen.queryByText(/Only a super admin/)).not.toBeInTheDocument(),
    );
  } else {
    await screen.findAllByText(/Only a super admin/);
  }
}

/** The form's submit button. */
const submit = () =>
  screen.getByRole("button", { name: "Create Filesystem Provider" });

const endpoint = () => screen.getByLabelText(/^Endpoint/);

describe("CreateFilesystemProvider host paths", () => {
  it("refuses a local path endpoint from a plain admin", async () => {
    await openForm();
    fireEvent.change(endpoint(), { target: { value: "/srv/git" } });
    expect(
      await screen.findByText(
        "Only a super admin can use a local path endpoint (anything but an https url).",
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();

    fireEvent.change(endpoint(), { target: { value: "https://github.com" } });
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("lets a super admin use a local path endpoint", async () => {
    mocks.superAdmin.value = true;
    await openForm();
    fireEvent.change(endpoint(), { target: { value: "file:///srv/git" } });
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("refuses a poll interval over 100 years", async () => {
    await openForm();
    fireEvent.change(endpoint(), { target: { value: "https://github.com" } });
    const interval = screen.getByLabelText(/^Poll Interval/);
    fireEvent.change(interval, { target: { value: "3153600001" } });
    expect(
      await screen.findByText(
        "Poll interval can be at most 3153600000 seconds (100 years).",
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();

    fireEvent.change(interval, { target: { value: "3153600000" } });
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("keeps a restored token file draft from a plain admin", async () => {
    window.localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        name: "github",
        endpoint: "https://github.com",
        poll_interval_secs: "300",
        credential_source: "File",
        credential: "",
        encryption_key: "",
        token_path: "/etc/cicada/core.config.toml",
      }),
    );
    await openForm();
    expect(screen.queryByLabelText(/Token File Path/)).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();
  });

  it("lets a super admin read the token from a file", async () => {
    mocks.superAdmin.value = true;
    window.localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        name: "github",
        endpoint: "https://github.com",
        poll_interval_secs: "300",
        credential_source: "File",
        credential: "",
        encryption_key: "",
        token_path: "/run/secrets/git-token",
      }),
    );
    await openForm();
    expect(screen.getByLabelText(/Token File Path/)).toBeEnabled();
    await waitFor(() => expect(submit()).toBeEnabled());
  });
});
