import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateSecretProvider from "./secret-provider";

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
  "create-secret-provider-draft-v3",
);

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
  mocks.superAdmin.value = false;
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
  // The credential source's description names the rule until the
  // user is known to be a super admin.
  if (mocks.superAdmin.value) {
    await screen.findByLabelText(/^Name/);
    await waitFor(() =>
      expect(screen.queryByText(/Only a super admin/)).not.toBeInTheDocument(),
    );
  } else {
    await screen.findAllByText(/Only a super admin/);
  }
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
            kind === "Barbican"
              ? /^Application Credential ID/
              : /^AppRole Role ID/,
          ),
        ).toHaveValue("");
      } finally {
        writes.restore();
      }
    },
  );

  it.each([
    [
      "Vault",
      /^AppRole Role ID/,
      ["hvs.CAESIJ0vaultTokenAbc", "s.legacyVaultToken1"],
    ],
    [
      "Barbican",
      /^Application Credential ID/,
      ["gAAAAABkBarbicanSecret", "a3f5e6c7d8b94c0e8f1a2b3c4d5e6f70"],
    ],
  ] as const)(
    "never persists a %s credential id: a token pasted one field too high stays out",
    async (kind, label, pasted) => {
      await openForm({ kind });
      const writes = storageWrites();
      try {
        const id = screen.getByLabelText(label);
        for (const value of [...pasted, "S_secret_S", SIGNING_KEY]) {
          fireEvent.change(id, { target: { value } });
        }
        fireEvent.change(screen.getByLabelText(/^Name/), {
          target: { value: "provider-1" },
        });
        await waitFor(() =>
          expect(JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).name).toBe(
            "provider-1",
          ),
        );
        expect(
          JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).credential_id,
        ).toBe("");
        for (const value of writes.values()) {
          for (const secret of [...pasted, "S_secret_S", SIGNING_KEY]) {
            expect(value).not.toContain(secret.slice(0, 16));
          }
        }
      } finally {
        writes.restore();
      }
    },
  );

  it("keeps a Cicada api key id", async () => {
    await openForm({ kind: "Cicada", auth_mode: "ApiKey" });
    fireEvent.change(screen.getByLabelText(/^API Key/), {
      target: { value: "K_remote_K" },
    });
    await waitFor(() =>
      expect(
        JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).credential_id,
      ).toBe("K_remote_K"),
    );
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
    expect(screen.getByLabelText(/^AppRole Role ID/)).toHaveValue("");
    await waitFor(() => expect(submit()).toBeEnabled());

    // Back to Cicada, a Vault role id shows why Create is disabled.
    fireEvent.change(screen.getByLabelText(/^AppRole Role ID/), {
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

describe("CreateSecretProvider Vault settings", () => {
  /** Opens a Vault draft with its address and fills the token. */
  async function openVault(draft: object = {}) {
    await openForm({ kind: "Vault", endpoint: "https://vault.test", ...draft });
    fireEvent.change(screen.getByLabelText(/^Token \/ Secret ID/), {
      target: { value: "hvs.token" },
    });
  }

  it("sends the namespace and the mounts", async () => {
    await openVault();
    fireEvent.change(screen.getByLabelText(/^Vault Namespace/), {
      target: { value: "admin/team-a" },
    });
    fireEvent.change(screen.getByLabelText(/^KV Mount/), {
      target: { value: "teams/a" },
    });
    fireEvent.change(screen.getByLabelText(/^Auth Mount/), {
      target: { value: "auth/team-approle" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateSecretProvider",
        expect.objectContaining({
          kind: "Vault",
          namespace: "admin/team-a",
          kv_mount: "teams/a",
          auth_mount: "auth/team-approle",
        }),
      ),
    );
  });

  it("leaves unset ones out", async () => {
    await openVault();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    const [, sent] = mocks.write.mock.calls[0] as [string, object];
    expect(sent).toMatchObject({
      namespace: undefined,
      kv_mount: undefined,
      auth_mount: undefined,
    });
  });

  it("refuses what Core refuses, in its words", async () => {
    await openVault();
    fireEvent.change(screen.getByLabelText(/^KV Mount/), {
      target: { value: "/teams/a" },
    });
    expect(
      await screen.findByText(
        "Invalid Vault 'kv_mount': write it without surrounding slashes or whitespace",
      ),
    ).toBeVisible();
    fireEvent.change(screen.getByLabelText(/^Auth Mount/), {
      target: { value: "approle" },
    });
    expect(
      await screen.findByText(
        "Invalid Vault 'auth_mount': an auth method is mounted under 'auth/', eg. 'auth/approle'",
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();
    fireEvent.submit(submit().closest("form")!);
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("sends none of them for another kind", async () => {
    // Left in the draft by a Vault one.
    await openForm({
      kind: "Barbican",
      endpoint: "https://keymanager.test",
      auth_endpoint: "https://keystone.test",
      credential_id: "app-cred",
      namespace: "admin",
      kv_mount: "teams/a",
      auth_mount: "auth/team-approle",
    });
    expect(screen.queryByLabelText(/^Vault Namespace/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/^Application Credential Secret/), {
      target: { value: "secret" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    const [, sent] = mocks.write.mock.calls[0] as [string, object];
    expect(sent).toMatchObject({
      kind: "Barbican",
      namespace: undefined,
      kv_mount: undefined,
      auth_mount: undefined,
    });
  });

  it("keeps them in the draft", async () => {
    await openVault();
    fireEvent.change(screen.getByLabelText(/^KV Mount/), {
      target: { value: "teams/a" },
    });
    await waitFor(() =>
      expect(
        JSON.parse(window.localStorage.getItem(DRAFT_KEY) ?? "{}"),
      ).toMatchObject({ kv_mount: "teams/a" }),
    );
  });
});

describe("CreateSecretProvider workload identity", () => {
  it("sends a super admin's Vault identity: the token file path and role, no credential", async () => {
    mocks.superAdmin.value = true;
    await openForm({
      kind: "Vault",
      endpoint: "https://vault.test",
      // Left over from a credential draft: never sent with an
      // identity.
      credential_id: "role-id",
      credential: "hvs.token",
      encryption_key: "enckey_1",
      token_path: "/run/token",
    });
    await pick("Encrypted on Database", "Workload Identity");
    // No AppRole role id, no credential, no key: the identity's
    // inputs instead, with the auth mount.
    await waitFor(() =>
      expect(
        screen.queryByLabelText(/^AppRole Role ID/),
      ).not.toBeInTheDocument(),
    );
    expect(
      screen.queryByLabelText(/^Token \/ Secret ID/),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("Credential Encryption Key"),
    ).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/^Auth Mount/), {
      target: { value: "auth/kubernetes-prod" },
    });
    fireEvent.change(
      screen.getByLabelText(/^Workload Identity Token File Path/),
      { target: { value: "/var/run/secrets/tokens/cicada" } },
    );
    // The role is required.
    expect(submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^Role/), {
      target: { value: "cicada" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateSecretProvider",
        expect.objectContaining({
          kind: "Vault",
          endpoint: "https://vault.test",
          auth_mount: "auth/kubernetes-prod",
          credential_id: undefined,
          credential: undefined,
          encryption_key: undefined,
          token_path: undefined,
          jwt_path: "/var/run/secrets/tokens/cicada",
          role: "cicada",
          federation_idp: undefined,
          federation_protocol: undefined,
          project_id: undefined,
        }),
      ),
    );
  });

  it("hides the Cicada auth and api key, warning of http with the identity token", async () => {
    mocks.superAdmin.value = true;
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "http://cicada.test",
      credential_id: "K_a_K",
      credential_source: "Identity",
      jwt_path: "/var/run/secrets/tokens/cicada",
    });
    expect(screen.queryByLabelText(/^API Key/)).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue("API Key")).not.toBeInTheDocument();
    expect(
      screen.getByText(
        /the workload identity token, the API tokens and the secret values travel unencrypted/,
      ),
    ).toBeVisible();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateSecretProvider",
        expect.objectContaining({
          kind: "Cicada",
          credential_id: undefined,
          credential: undefined,
          jwt_path: "/var/run/secrets/tokens/cicada",
        }),
      ),
    );
  });

  it("is a super admin's: a plain admin's restored identity draft cannot be submitted", async () => {
    await openForm({
      kind: "Cicada",
      endpoint: "https://cicada.test",
      credential_source: "Identity",
      jwt_path: "/etc/cicada/core.config.toml",
    });
    expect(
      screen.queryByLabelText(/Workload Identity Token File Path/),
    ).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();
    fireEvent.click(select("Workload Identity (super admin only)"));
    expect(
      await screen.findByRole("option", {
        name: "Workload Identity (super admin only)",
      }),
    ).toHaveAttribute("data-combobox-disabled", "true");
  });

  it("keeps the identity's path and companions in the draft", async () => {
    mocks.superAdmin.value = true;
    await openForm({
      kind: "Barbican",
      endpoint: "https://keymanager.test",
      auth_endpoint: "https://keystone.test",
      credential_source: "Identity",
    });
    fireEvent.change(
      screen.getByLabelText(/^Workload Identity Token File Path/),
      { target: { value: "/var/run/secrets/tokens/cicada" } },
    );
    fireEvent.change(screen.getByLabelText(/^Project ID/), {
      target: { value: "project-1" },
    });
    await waitFor(() =>
      expect(
        JSON.parse(window.localStorage.getItem(DRAFT_KEY) ?? "{}"),
      ).toMatchObject({
        credential_source: "Identity",
        jwt_path: "/var/run/secrets/tokens/cicada",
        project_id: "project-1",
      }),
    );
  });
});
