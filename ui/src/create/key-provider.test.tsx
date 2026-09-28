import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateKeyProvider from "./key-provider";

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
const DRAFT_KEY = "create-key-provider-draft-v1";

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA";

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
