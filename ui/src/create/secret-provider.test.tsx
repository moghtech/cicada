import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateSecretProvider from "./secret-provider";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
      getUser: async () => ({ id: "admin", admin: true, super_admin: false }),
    }),
  };
});

/** The persisted create-form draft. */
const DRAFT_KEY = "create-secret-provider-draft-v3";

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

/** Every value written to localStorage from now on. */
function storageWrites() {
  const spy = vi.spyOn(Storage.prototype, "setItem");
  return {
    values: () => spy.mock.calls.map(([, value]) => String(value)),
    restore: () => spy.mockRestore(),
  };
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  window.localStorage.clear();
});

/** Restores `draft` and opens the form once the user is in. */
async function openForm(draft: object) {
  window.localStorage.setItem(
    DRAFT_KEY,
    JSON.stringify({
      name: "remote",
      cache_ttl_secs: "120",
      endpoint: "",
      auth_endpoint: "",
      credential_id: "",
      credential_source: "Database",
      credential: "",
      encryption_key: "",
      token_path: "",
      ...draft,
    }),
  );
  mocks.read.mockRejectedValue(new Error("unexpected read"));
  mocks.write.mockResolvedValue({});
  renderApp(<CreateSecretProvider />);
  fireEvent.click(screen.getByRole("button", { name: "Create Provider" }));
  await screen.findAllByText(/Only a super admin/);
}

/** A select's input, by the value it shows (its hidden input holds
 * the value too). */
const select = (value: string) =>
  screen
    .getAllByDisplayValue(value)
    .find((input) => input.getAttribute("type") !== "hidden")!;

async function pick(current: string, option: string) {
  fireEvent.click(select(current));
  fireEvent.click(await screen.findByRole("option", { name: option }));
}

const submit = () =>
  screen.getByRole("button", { name: "Create Secret Provider" });

describe("CreateSecretProvider Cicada kind", () => {
  it("sends no Barbican leftovers in signing key mode", async () => {
    await openForm({
      kind: "Barbican",
      endpoint: "https://keymanager.test",
      auth_endpoint: "https://keystone.test",
      credential_id: "app-cred",
    });
    await pick("Barbican", "Cicada");
    await pick("API Key", "Signing Key");
    expect(screen.queryByLabelText(/^API Key/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/^Cicada Core Address/), {
      target: { value: "https://cicada.test" },
    });
    fireEvent.change(screen.getByLabelText(/^Signing Key \(Private Key\)/), {
      target: { value: SIGNING_KEY },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateSecretProvider",
        expect.objectContaining({
          kind: "Cicada",
          endpoint: "https://cicada.test",
          auth_endpoint: undefined,
          credential_id: undefined,
          credential: SIGNING_KEY,
        }),
      ),
    );
  });

  it("sends the API key in API key mode", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "https://cicada.test",
    });
    fireEvent.change(screen.getByLabelText(/^API Secret/), {
      target: { value: "S_a_S" },
    });
    // The API key is required, and has its form.
    expect(submit()).toBeDisabled();
    const key = screen.getByLabelText(/^API Key/);
    fireEvent.change(key, { target: { value: "role-id" } });
    expect(await screen.findByText(/remote key id: K_…_K/)).toBeVisible();
    fireEvent.change(key, { target: { value: " K_a_K " } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateSecretProvider",
        expect.objectContaining({
          kind: "Cicada",
          auth_endpoint: undefined,
          credential_id: "K_a_K",
          credential: "S_a_S",
        }),
      ),
    );
  });

  it("refuses a credential of the other auth mode", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "https://cicada.test",
      credential_id: "K_a_K",
    });
    fireEvent.change(screen.getByLabelText(/^API Secret/), {
      target: { value: "K_a_K:S_a_S" },
    });
    expect(await screen.findByText(/goes in its own field/)).toBeVisible();
    expect(submit()).toBeDisabled();
  });

  it("warns of a plain http endpoint, per auth mode", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "http://cicada.test",
    });
    expect(
      await screen.findByText(/the API secret, the API tokens/),
    ).toBeVisible();
    await pick("API Key", "Signing Key");
    await waitFor(() =>
      expect(
        screen.queryByText(/the API secret, the API tokens/),
      ).not.toBeInTheDocument(),
    );
    expect(
      screen.getByText(/the secret values travel unencrypted/),
    ).toBeVisible();
  });
});

describe("CreateSecretProvider draft", () => {
  it.each([
    ["an api secret", "S_secret_S", "Vault / OpenBao"],
    ["a whole api key", "K_a_K:S_secret_S", "Barbican"],
    ["a private key", SIGNING_KEY, "Vault / OpenBao"],
    [
      "a private key PEM",
      `-----BEGIN PRIVATE KEY-----\n${SIGNING_KEY}\n-----END PRIVATE KEY-----`,
      "Barbican",
    ],
  ])(
    "never persists %s pasted as the API key, nor after a kind switch",
    async (_, secret, kind) => {
      await openForm({ kind: "Cicada", auth_mode: "ApiKey" });
      const writes = storageWrites();
      try {
        fireEvent.change(screen.getByLabelText(/^API Key/), {
          target: { value: secret },
        });
        await pick("Cicada", kind);
        await waitFor(() =>
          expect(JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).kind).toBe(
            kind === "Barbican" ? "Barbican" : "Vault",
          ),
        );
        const key = secret.slice(0, 16);
        expect(writes.values().length).toBeGreaterThan(0);
        for (const value of writes.values()) {
          expect(value).not.toContain(key);
        }
        expect(window.localStorage.getItem(DRAFT_KEY)).not.toContain(key);
        // The field the secret was in is cleared by the switch.
        expect(
          screen.getByLabelText(
            kind === "Barbican" ? /^Application Credential ID/ : /^AppRole/,
          ),
        ).toHaveValue("");
      } finally {
        writes.restore();
      }
    },
  );

  it("never persists a secret as the credential id, whatever the kind", async () => {
    await openForm({ kind: "Vault" });
    const writes = storageWrites();
    try {
      const roleId = screen.getByLabelText(/^AppRole/);
      fireEvent.change(roleId, { target: { value: "S_secret_S" } });
      fireEvent.change(roleId, { target: { value: SIGNING_KEY } });
      fireEvent.change(roleId, { target: { value: "role-1234" } });
      await waitFor(() =>
        expect(
          JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).credential_id,
        ).toBe("role-1234"),
      );
      for (const value of writes.values()) {
        expect(value).not.toContain("S_secret_S");
        expect(value).not.toContain(SIGNING_KEY.slice(0, 16));
      }
    } finally {
      writes.restore();
    }
  });
});

describe("CreateSecretProvider kind switch", () => {
  it("re-checks the fields under the new kind's rules", async () => {
    await openForm({ kind: "Cicada", auth_mode: "ApiKey" });
    fireEvent.change(screen.getByLabelText(/^Cicada Core Address/), {
      target: { value: "vault.test:8200" },
    });
    expect(
      await screen.findByText(/an https:\/\/ \(or http:\/\/\) url/),
    ).toBeVisible();
    fireEvent.change(screen.getByLabelText(/^API Secret/), {
      target: { value: "K_a_K:S_a_S" },
    });
    expect(await screen.findByText(/goes in its own field/)).toBeVisible();
    fireEvent.change(screen.getByLabelText(/^API Key/), {
      target: { value: "role-id" },
    });
    expect(await screen.findByText(/remote key id: K_…_K/)).toBeVisible();

    // All three are fine for Vault (and the invalid API key is
    // cleared): no error stays behind.
    await pick("Cicada", "Vault / OpenBao");
    await waitFor(() =>
      expect(
        screen.queryByText(/https:\/\/ \(or http/),
      ).not.toBeInTheDocument(),
    );
    expect(screen.queryByText(/goes in its own field/)).not.toBeInTheDocument();
    expect(screen.queryByText(/remote key id/)).not.toBeInTheDocument();
    expect(
      screen.queryByText(/Enter the remote API key/),
    ).not.toBeInTheDocument();
    expect(screen.getByLabelText(/^AppRole/)).toHaveValue("");
    await waitFor(() => expect(submit()).toBeEnabled());

    // Back to Cicada, a Vault role id shows why Create is disabled.
    fireEvent.change(screen.getByLabelText(/^AppRole/), {
      target: { value: "role-id" },
    });
    await pick("Vault / OpenBao", "Cicada");
    expect(await screen.findByText(/remote key id: K_…_K/)).toBeVisible();
    expect(
      screen.getByText(/an https:\/\/ \(or http:\/\/\) url/),
    ).toBeVisible();
    expect(screen.getByText(/goes in its own field/)).toBeVisible();
    expect(submit()).toBeDisabled();
  });

  it("leaves no error on an empty field under the new kind", async () => {
    await openForm({ kind: "Cicada", auth_mode: "ApiKey" });
    const key = screen.getByLabelText(/^API Key/);
    fireEvent.change(key, { target: { value: "K_a" } });
    fireEvent.change(key, { target: { value: "" } });
    expect(await screen.findByText(/Enter the remote API key/)).toBeVisible();
    // Barbican requires the id too, but an empty field shows no error
    // until it is used.
    await pick("Cicada", "Barbican");
    await screen.findByLabelText(/^Application Credential ID/);
    await waitFor(() =>
      expect(
        screen.queryByText(/Enter the remote API key/),
      ).not.toBeInTheDocument(),
    );
    expect(
      screen.queryByText(/Application credential ID is required/),
    ).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();
  });
});
