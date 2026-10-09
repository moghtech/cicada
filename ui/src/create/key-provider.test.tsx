import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateKeyProvider from "./key-provider";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
      getUser: async () => ({ id: "admin", admin: true, super_admin: false }),
    }),
  };
});

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey("test-user", "create-key-provider-draft-v1");

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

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
      name: "remote-kms",
      kind: "Vault",
      endpoint: "",
      auth_endpoint: "",
      kms_id: "",
      credential_id: "",
      auth_mode: "ApiKey",
      credential_source: "Database",
      credential: "",
      certificate: "",
      certificate_key: "",
      encryption_key: "",
      token_path: "",
      certificate_path: "",
      certificate_key_path: "",
      ...draft,
    }),
  );
  mocks.read.mockRejectedValue(new Error("unexpected read"));
  mocks.write.mockResolvedValue({});
  renderApp(<CreateKeyProvider />);
  fireEvent.click(screen.getByRole("button", { name: "Create Provider" }));
  await screen.findByLabelText(/^Name/);
}

const submit = () =>
  screen.getByRole("button", { name: "Create Key Provider" });

describe("CreateKeyProvider per kind payloads", () => {
  it("sends no other kind's leftovers for Cicada in signing key mode", async () => {
    // The draft carries every other kind's fields (as a draft
    // switched between kinds would): none of them may be sent.
    await openForm({
      kind: "Cicada",
      auth_mode: "SigningKey",
      endpoint: "https://cicada.test",
      auth_endpoint: "https://keystone.test",
      kms_id: "kms-domain",
      certificate: "CERT PEM",
      certificate_key: "CERT KEY PEM",
      credential_id: "K_stale_K",
      credential: SIGNING_KEY,
      encryption_key: "enckey_bootstrap",
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateKeyProvider",
        expect.objectContaining({
          kind: "Cicada",
          endpoint: "https://cicada.test",
          credential: SIGNING_KEY,
          encryption_key: "enckey_bootstrap",
          auth_endpoint: undefined,
          kms_id: undefined,
          credential_id: undefined,
          certificate: undefined,
          certificate_key: undefined,
          token_path: undefined,
          certificate_path: undefined,
          certificate_key_path: undefined,
        }),
      ),
    );
  });

  it("sends the trimmed API key in API key mode", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "https://cicada.test",
      credential: "S_a_S",
      encryption_key: "enckey_bootstrap",
    });
    fireEvent.change(screen.getByLabelText(/^API Key/), {
      target: { value: " K_a_K " },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateKeyProvider",
        expect.objectContaining({
          kind: "Cicada",
          credential_id: "K_a_K",
          credential: "S_a_S",
          auth_endpoint: undefined,
          kms_id: undefined,
        }),
      ),
    );
  });

  it("never sends a stale credential_id for OvhKms", async () => {
    // credential_id belongs to Vault (AppRole), Barbican and
    // Cicada api key mode; an OvhKms create drops a draft leftover.
    await openForm({
      kind: "OvhKms",
      endpoint: "https://eu-west-rbx.okms.ovh.net",
      kms_id: "kms-domain",
      credential_id: "K_stale_K",
      credential: "ovh-bearer-token",
      encryption_key: "enckey_bootstrap",
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateKeyProvider",
        expect.objectContaining({
          kind: "OvhKms",
          kms_id: "kms-domain",
          credential_id: undefined,
          auth_endpoint: undefined,
        }),
      ),
    );
  });
});

describe("CreateKeyProvider Vault settings", () => {
  /** Opens a Vault draft with its address, bootstrap key and token. */
  async function openVault(draft: object = {}) {
    await openForm({
      kind: "Vault",
      endpoint: "https://vault.test",
      encryption_key: "enckey_bootstrap",
      ...draft,
    });
    fireEvent.change(screen.getByLabelText(/^Token \/ Secret ID/), {
      target: { value: "hvs.token" },
    });
  }

  it("sends the namespace and the mounts", async () => {
    await openVault();
    fireEvent.change(screen.getByLabelText(/^Vault Namespace/), {
      target: { value: "admin" },
    });
    fireEvent.change(screen.getByLabelText(/^KV Mount/), {
      target: { value: "teams/a" },
    });
    fireEvent.change(screen.getByLabelText(/^AppRole Mount/), {
      target: { value: "auth/team-approle" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateKeyProvider",
        expect.objectContaining({
          kind: "Vault",
          namespace: "admin",
          kv_mount: "teams/a",
          approle_mount: "auth/team-approle",
        }),
      ),
    );
  });

  it("refuses what Core refuses, in its words", async () => {
    await openVault();
    fireEvent.change(screen.getByLabelText(/^Vault Namespace/), {
      target: { value: "ädmin" },
    });
    expect(
      await screen.findByText(
        "Invalid Vault 'namespace': it is sent as a header, in printable ASCII",
      ),
    ).toBeVisible();
    fireEvent.change(screen.getByLabelText(/^KV Mount/), {
      target: { value: "teams/../a" },
    });
    expect(
      await screen.findByText(
        "Invalid Vault 'kv_mount': it must not contain empty, '.' or '..' path components, '%', '?', '#', '\\' or control characters",
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();
  });

  it("sends none of them for another kind", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "SigningKey",
      endpoint: "https://cicada.test",
      credential: SIGNING_KEY,
      encryption_key: "enckey_bootstrap",
      namespace: "admin",
      kv_mount: "teams/a",
      approle_mount: "auth/team-approle",
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    const [, sent] = mocks.write.mock.calls[0] as [string, object];
    expect(sent).toMatchObject({
      kind: "Cicada",
      namespace: undefined,
      kv_mount: undefined,
      approle_mount: undefined,
    });
  });
});
