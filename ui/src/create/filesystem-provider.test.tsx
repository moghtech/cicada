import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateFilesystemProvider from "./filesystem-provider";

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
        id: "admin",
        admin: true,
        super_admin: mocks.superAdmin.value,
      }),
    }),
  };
});

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey(
  "test-user",
  "create-filesystem-provider-draft-v2",
);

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

  it("refuses a credential in the endpoint url, and never stores it", async () => {
    await openForm();
    fireEvent.change(endpoint(), {
      target: { value: "https://oauth2:glpat-secret@gitlab.com" },
    });
    expect(
      await screen.findByText(
        "The address must not carry a user or password: the credential goes in its own field",
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();
    await waitFor(() =>
      expect(
        JSON.parse(window.localStorage.getItem(DRAFT_KEY) ?? "{}").endpoint,
      ).toBe("https://gitlab.com"),
    );
    expect(window.localStorage.getItem(DRAFT_KEY)).not.toContain("glpat");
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

describe("CreateFilesystemProvider Cicada kind", () => {
  const SIGNING_KEY =
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

  /** A restored Cicada draft (the credential is never persisted). */
  const cicadaDraft = (over: object = {}) =>
    window.localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        name: "remote",
        kind: "Cicada",
        endpoint: "https://cicada.test",
        auth_mode: "ApiKey",
        credential_id: "",
        poll_interval_secs: "300",
        credential_source: "Database",
        credential: "",
        encryption_key: "",
        token_path: "",
        ...over,
      }),
    );

  /** A select's input, by the value it shows (its hidden input
   * holds the value too). */
  const select = (value: string) =>
    screen
      .getAllByDisplayValue(value)
      .find((input) => input.getAttribute("type") !== "hidden")!;

  it("switches off the None credential source for Cicada", async () => {
    await openForm();
    expect(select("None (Public Repository)")).toBeVisible();
    fireEvent.click(select("Git"));
    fireEvent.click(await screen.findByRole("option", { name: "Cicada" }));
    await waitFor(() => select("Encrypted on Database"));
    expect(screen.getByLabelText(/^Cicada Core Address/)).toBeVisible();
    expect(select("API Key")).toBeVisible();
    fireEvent.click(select("Encrypted on Database"));
    await screen.findByRole("option", { name: "Encrypted on Database" });
    expect(
      screen.queryByRole("option", { name: "None (Public Repository)" }),
    ).not.toBeInTheDocument();
  });

  it("refuses a local endpoint, even from a super admin", async () => {
    mocks.superAdmin.value = true;
    cicadaDraft({ credential_id: "K_a_K" });
    await openForm();
    fireEvent.change(screen.getByLabelText(/^API Secret/), {
      target: { value: "S_a_S" },
    });
    const address = screen.getByLabelText(/^Cicada Core Address/);
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.change(address, { target: { value: "file:///srv/cicada" } });
    expect(await screen.findByText(/never a local path/)).toBeVisible();
    expect(submit()).toBeDisabled();
    fireEvent.change(address, { target: { value: "/srv/cicada" } });
    expect(await screen.findByText(/address is a url/)).toBeVisible();
    expect(submit()).toBeDisabled();
  });

  it("accepts a plain http endpoint, warning of it per auth mode", async () => {
    cicadaDraft({ credential_id: "K_a_K" });
    await openForm();
    fireEvent.change(screen.getByLabelText(/^API Secret/), {
      target: { value: "S_a_S" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    expect(screen.queryByText("Unencrypted endpoint")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/^Cicada Core Address/), {
      target: { value: "http://cicada.test" },
    });
    expect(
      await screen.findByText(
        /the API secret, the API tokens and the file contents travel unencrypted/,
      ),
    ).toBeVisible();
    expect(screen.getByText("Unencrypted endpoint")).toBeVisible();
    await waitFor(() => expect(submit()).toBeEnabled());

    fireEvent.click(select("API Key"));
    fireEvent.click(await screen.findByRole("option", { name: "Signing Key" }));
    await waitFor(() =>
      expect(
        screen.queryByText(/the API secret, the API tokens/),
      ).not.toBeInTheDocument(),
    );
    expect(
      screen.getByText(/Plain http: the file contents travel unencrypted/),
    ).toBeVisible();
    fireEvent.change(screen.getByLabelText(/^Signing Key \(Private Key\)/), {
      target: { value: SIGNING_KEY },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    mocks.write.mockResolvedValue({});
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateFilesystemProvider",
        expect.objectContaining({
          kind: "Cicada",
          endpoint: "http://cicada.test",
          credential_id: undefined,
          credential: SIGNING_KEY,
        }),
      ),
    );
  });

  it("warns of Cicada endpoints only", async () => {
    await openForm();
    // Git's http endpoint is the server's to refuse.
    fireEvent.change(endpoint(), { target: { value: "http://git.test" } });
    expect(endpoint()).toHaveValue("http://git.test");
    expect(screen.queryByText("Unencrypted endpoint")).not.toBeInTheDocument();
    fireEvent.click(select("Git"));
    fireEvent.click(await screen.findByRole("option", { name: "Cicada" }));
    expect(await screen.findByText("Unencrypted endpoint")).toBeVisible();
  });

  it("sends the API key and its secret in API key mode", async () => {
    cicadaDraft();
    await openForm();
    fireEvent.change(screen.getByLabelText(/^API Secret/), {
      target: { value: "S_a_S" },
    });
    // The API key is required.
    expect(submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^API Key/), {
      target: { value: "K_a_K" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    mocks.write.mockResolvedValue({});
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateFilesystemProvider", {
        name: "github",
        kind: "Cicada",
        endpoint: "https://cicada.test",
        credential_id: "K_a_K",
        poll_interval_secs: 300,
        credential: "S_a_S",
        encryption_key: undefined,
        token_path: undefined,
      }),
    );
  });

  it("hides and never sends the API key in signing key mode", async () => {
    cicadaDraft({ auth_mode: "SigningKey", credential_id: "K_left_K" });
    await openForm();
    expect(screen.queryByLabelText(/^API Key/)).not.toBeInTheDocument();
    const credential = screen.getByLabelText(/^Signing Key \(Private Key\)/);
    fireEvent.change(credential, { target: { value: "S_a_S" } });
    expect(await screen.findByText(/looks like an API key/)).toBeVisible();
    expect(submit()).toBeDisabled();
    fireEvent.change(credential, { target: { value: SIGNING_KEY } });
    await waitFor(() => expect(submit()).toBeEnabled());
    mocks.write.mockResolvedValue({});
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateFilesystemProvider",
        expect.objectContaining({
          kind: "Cicada",
          credential_id: undefined,
          credential: SIGNING_KEY,
        }),
      ),
    );
  });

  it("never persists a secret pasted as the API key", async () => {
    cicadaDraft();
    await openForm();
    fireEvent.change(screen.getByLabelText(/^API Key/), {
      target: { value: "S_secret_S" },
    });
    await waitFor(() =>
      expect(JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).name).toBe(
        "github",
      ),
    );
    expect(window.localStorage.getItem(DRAFT_KEY)).not.toContain("S_secret_S");
  });

  it("never persists a private key pasted as the API key, nor after a kind switch", async () => {
    cicadaDraft();
    await openForm();
    const spy = vi.spyOn(Storage.prototype, "setItem");
    try {
      fireEvent.change(screen.getByLabelText(/^API Key/), {
        target: { value: SIGNING_KEY },
      });
      fireEvent.click(select("Cicada"));
      fireEvent.click(await screen.findByRole("option", { name: "Git" }));
      await waitFor(() =>
        expect(JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).kind).toBe(
          "Git",
        ),
      );
      const key = SIGNING_KEY.slice(0, 16);
      for (const [, value] of spy.mock.calls) {
        expect(String(value)).not.toContain(key);
      }
      // Nor does it linger in the form, hidden while Git.
      fireEvent.click(select("Git"));
      fireEvent.click(await screen.findByRole("option", { name: "Cicada" }));
      expect(await screen.findByLabelText(/^API Key/)).toHaveValue("");
    } finally {
      spy.mockRestore();
    }
  });

  it("re-checks the fields under the new kind's rules", async () => {
    await openForm();
    fireEvent.change(endpoint(), { target: { value: "https://cicada.test" } });
    fireEvent.click(select("None (Public Repository)"));
    fireEvent.click(
      await screen.findByRole("option", { name: "Encrypted on Database" }),
    );
    fireEvent.change(await screen.findByLabelText(/^Https Token/), {
      target: { value: "github_pat_abc" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());

    // A git token is no Cicada API secret: shown, not just a
    // disabled Create. The empty API key shows nothing yet.
    fireEvent.click(select("Git"));
    fireEvent.click(await screen.findByRole("option", { name: "Cicada" }));
    expect(
      await screen.findByText(/the credential is the API key's secret/),
    ).toBeVisible();
    expect(
      screen.queryByText(/Enter the remote API key/),
    ).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/^API Key/), {
      target: { value: "role-id" },
    });
    expect(await screen.findByText(/remote key id: K_…_K/)).toBeVisible();
    fireEvent.click(select("Cicada"));
    fireEvent.click(await screen.findByRole("option", { name: "Git" }));
    await waitFor(() =>
      expect(
        screen.queryByText(/the credential is the API key's secret/),
      ).not.toBeInTheDocument(),
    );
    await waitFor(() => expect(submit()).toBeEnabled());

    // The invalid API key was cleared on the way out: back on Cicada
    // its empty field shows no stale error.
    fireEvent.click(select("Git"));
    fireEvent.click(await screen.findByRole("option", { name: "Cicada" }));
    expect(await screen.findByLabelText(/^API Key/)).toHaveValue("");
    expect(screen.queryByText(/remote key id/)).not.toBeInTheDocument();
    expect(
      screen.queryByText(/Enter the remote API key/),
    ).not.toBeInTheDocument();
  });
});

describe("CreateFilesystemProvider workload identity", () => {
  /** A select's input, by the value it shows (its hidden input
   * holds the value too). */
  const select = (value: string) =>
    screen
      .getAllByDisplayValue(value)
      .find((input) => input.getAttribute("type") !== "hidden")!;

  it("sends a super admin's Cicada identity: the token file path, no credential", async () => {
    mocks.superAdmin.value = true;
    window.localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        name: "remote",
        kind: "Cicada",
        endpoint: "https://cicada.test",
        auth_mode: "ApiKey",
        // Left over from an api key draft: never sent with an
        // identity.
        credential_id: "K_a_K",
        poll_interval_secs: "300",
        credential_source: "Database",
        credential: "",
        encryption_key: "",
        token_path: "",
        jwt_path: "",
      }),
    );
    await openForm();
    fireEvent.click(select("Encrypted on Database"));
    fireEvent.click(
      await screen.findByRole("option", { name: "Workload Identity" }),
    );
    // The Auth select and the api key hide: nothing is stored.
    await waitFor(() =>
      expect(screen.queryByLabelText(/^API Key/)).not.toBeInTheDocument(),
    );
    expect(screen.queryByDisplayValue("API Key")).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^API Secret/)).not.toBeInTheDocument();
    // The path is required.
    expect(submit()).toBeDisabled();
    fireEvent.change(
      screen.getByLabelText(/^Workload Identity Token File Path/),
      { target: { value: "/var/run/secrets/tokens/cicada" } },
    );
    await waitFor(() => expect(submit()).toBeEnabled());
    mocks.write.mockResolvedValue({});
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("CreateFilesystemProvider", {
        name: "github",
        kind: "Cicada",
        endpoint: "https://cicada.test",
        credential_id: undefined,
        poll_interval_secs: 300,
        credential: undefined,
        encryption_key: undefined,
        token_path: undefined,
        jwt_path: "/var/run/secrets/tokens/cicada",
      }),
    );
  });

  it("offers no identity on Git, and blocks a plain admin from picking it on Cicada", async () => {
    await openForm();
    fireEvent.click(select("None (Public Repository)"));
    await screen.findByRole("option", { name: "Encrypted on Database" });
    expect(
      screen.queryByRole("option", { name: /Workload Identity/ }),
    ).not.toBeInTheDocument();
    fireEvent.click(select("Git"));
    fireEvent.click(await screen.findByRole("option", { name: "Cicada" }));
    await waitFor(() => select("Encrypted on Database"));
    fireEvent.click(select("Encrypted on Database"));
    expect(
      await screen.findByRole("option", {
        name: "Workload Identity (super admin only)",
      }),
    ).toHaveAttribute("data-combobox-disabled", "true");
  });

  it("keeps a restored identity draft from a plain admin unsubmittable", async () => {
    window.localStorage.setItem(
      DRAFT_KEY,
      JSON.stringify({
        name: "remote",
        kind: "Cicada",
        endpoint: "https://cicada.test",
        auth_mode: "ApiKey",
        credential_id: "",
        poll_interval_secs: "300",
        credential_source: "Identity",
        credential: "",
        encryption_key: "",
        token_path: "",
        jwt_path: "/etc/cicada/core.config.toml",
      }),
    );
    await openForm();
    expect(
      screen.queryByLabelText(/Workload Identity Token File Path/),
    ).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();
  });
});
