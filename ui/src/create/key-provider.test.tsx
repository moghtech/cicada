import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateKeyProvider from "./key-provider";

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
const DRAFT_KEY = draftStorageKey("test-user", "create-key-provider-draft-v1");

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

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

const submit = () =>
  screen.getByRole("button", { name: "Create Key Provider" });

/** A select's input, by the value it shows (its hidden input holds
 * the value too). */
const select = (value: string) =>
  screen
    .getAllByDisplayValue(value)
    .find((input) => input.getAttribute("type") !== "hidden")!;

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

  it("sends an OvhKms bearer token without a client id or token endpoint", async () => {
    await openForm({
      kind: "OvhKms",
      endpoint: "https://eu-west-rbx.okms.ovh.net",
      kms_id: "kms-domain",
      credential: "ovh-bearer-token",
      encryption_key: "enckey_bootstrap",
    });
    expect(screen.getByLabelText(/^Bearer Token/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^mTLS Certificate \(PEM\)/)).toBeVisible();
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
          credential: "ovh-bearer-token",
          jwt_path: undefined,
        }),
      ),
    );
  });

  it("sends an OvhKms service account's client id and token endpoint, no certificate", async () => {
    await openForm({
      kind: "OvhKms",
      endpoint: "https://eu-west-rbx.okms.ovh.net",
      kms_id: "kms-domain",
      credential_id: "service-account-client-id",
      // Left over from a certificate draft: hidden, never sent.
      certificate: "CERT PEM",
      certificate_key: "CERT KEY PEM",
      encryption_key: "enckey_bootstrap",
    });
    // The credential reads as the client secret, the certificate
    // inputs give way to a note.
    expect(screen.queryByLabelText(/^Bearer Token/)).not.toBeInTheDocument();
    expect(
      screen.queryByLabelText(/^mTLS Certificate/),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(
        /^With a service account client id the credential is its client secret/,
      ),
    ).toBeVisible();
    fireEvent.change(screen.getByLabelText(/^Token Endpoint/), {
      target: { value: "https://ca.ovh.com/auth/oauth2/token" },
    });
    // The client secret is required.
    expect(submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^Client Secret/), {
      target: { value: "client-secret" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateKeyProvider",
        expect.objectContaining({
          kind: "OvhKms",
          kms_id: "kms-domain",
          credential_id: "service-account-client-id",
          auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
          credential: "client-secret",
          certificate: undefined,
          certificate_key: undefined,
          jwt_path: undefined,
        }),
      ),
    );
  });

  it("refuses an OvhKms token endpoint without a client id", async () => {
    await openForm({
      kind: "OvhKms",
      endpoint: "https://eu-west-rbx.okms.ovh.net",
      kms_id: "kms-domain",
      credential: "ovh-bearer-token",
      encryption_key: "enckey_bootstrap",
    });
    fireEvent.change(screen.getByLabelText(/^Token Endpoint/), {
      target: { value: "https://ca.ovh.com/auth/oauth2/token" },
    });
    expect(
      await screen.findByText(
        "'auth_endpoint' on an OvhKms provider is the token endpoint of a service account login: set 'credential_id'",
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();
    // A client id makes it a service account login: the refusal
    // goes, and the token is now its client secret.
    fireEvent.change(screen.getByLabelText(/^Service Account Client ID/), {
      target: { value: "client-id" },
    });
    await waitFor(() =>
      expect(
        screen.queryByText(/is the token endpoint of a service account/),
      ).not.toBeInTheDocument(),
    );
    expect(await screen.findByLabelText(/^Client Secret/)).toHaveValue(
      "ovh-bearer-token",
    );
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("offers no workload identity on OvhKms", async () => {
    await openForm({
      kind: "OvhKms",
      endpoint: "https://eu-west-rbx.okms.ovh.net",
      kms_id: "kms-domain",
    });
    fireEvent.click(select("Encrypted on Database"));
    await screen.findByRole("option", { name: "Encrypted on Database" });
    expect(
      screen.queryByRole("option", { name: /Workload Identity/ }),
    ).not.toBeInTheDocument();
  });
});

describe("CreateKeyProvider workload identity", () => {
  it("is a super admin's: a plain admin cannot pick it", async () => {
    await openForm({ kind: "Vault", endpoint: "https://vault.test" });
    fireEvent.click(select("Encrypted on Database"));
    const option = await screen.findByRole("option", {
      name: "Workload Identity (super admin only)",
    });
    expect(option).toHaveAttribute("data-combobox-disabled", "true");
  });

  it("keeps a restored identity draft from a plain admin unsubmittable", async () => {
    await openForm({
      kind: "Vault",
      endpoint: "https://vault.test",
      credential_source: "Identity",
      jwt_path: "/var/run/secrets/tokens/cicada",
      role: "cicada",
    });
    expect(
      screen.queryByLabelText(/Workload Identity Token File Path/),
    ).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Role/)).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();
  });

  it("sends a super admin's Barbican identity, with its companions and no credential", async () => {
    mocks.superAdmin.value = true;
    await openForm({
      kind: "Barbican",
      endpoint: "https://keymanager.test",
      auth_endpoint: "https://keystone.test",
      // Left over from a credential draft: never sent with an
      // identity.
      credential_id: "app-cred",
      credential: "app-secret",
      encryption_key: "enckey_bootstrap",
      token_path: "/run/secret",
      credential_source: "Identity",
    });
    // No application credential id, no credential, no bootstrap key.
    expect(
      screen.queryByLabelText(/^Application Credential ID/),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByLabelText(/^Application Credential Secret/),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("Bootstrap Key")).not.toBeInTheDocument();
    fireEvent.change(
      screen.getByLabelText(/^Workload Identity Token File Path/),
      { target: { value: "/var/run/secrets/tokens/cicada" } },
    );
    fireEvent.change(screen.getByLabelText(/^Federation Identity Provider/), {
      target: { value: "k8s" },
    });
    // The project is required too.
    expect(submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^Project ID/), {
      target: { value: "project-1" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateKeyProvider",
        expect.objectContaining({
          kind: "Barbican",
          auth_endpoint: "https://keystone.test",
          credential_id: undefined,
          credential: undefined,
          encryption_key: undefined,
          token_path: undefined,
          jwt_path: "/var/run/secrets/tokens/cicada",
          federation_idp: "k8s",
          federation_protocol: undefined,
          project_id: "project-1",
          role: undefined,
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
    fireEvent.change(screen.getByLabelText(/^Auth Mount/), {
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
          auth_mount: "auth/team-approle",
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
      auth_mount: "auth/team-approle",
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    const [, sent] = mocks.write.mock.calls[0] as [string, object];
    expect(sent).toMatchObject({
      kind: "Cicada",
      namespace: undefined,
      kv_mount: undefined,
      auth_mount: undefined,
    });
  });
});
