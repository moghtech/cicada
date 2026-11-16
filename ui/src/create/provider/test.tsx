import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateProvider from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The signed in user's admin flag: the paths on the Core host are
   * an admin's alone. */
  admin: { value: true },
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
      getUser: async () => ({ id: "admin", admin: mocks.admin.value }),
    }),
  };
});

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey("test-user", "create-provider-draft-v1");

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

/** The empty draft, as the form persists it. */
const EMPTY = {
  name: "remote",
  kind: "Vault",
  endpoint: "",
  auth_endpoint: "",
  kms_id: "",
  credential_id: "",
  namespace: "",
  kv_mount: "",
  auth_mount: "",
  auth_mode: "ApiKey",
  credential_source: "Database",
  credential: "",
  certificate: "",
  certificate_key: "",
  encryption_key: "",
  token_path: "",
  certificate_path: "",
  certificate_key_path: "",
  jwt_path: "",
  role: "",
  federation_idp: "",
  federation_protocol: "",
  project_id: "",
  cache_ttl_secs: "120",
  poll_interval_secs: "300",
};

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin.value = true;
  window.localStorage.clear();
});

/** Every value written to localStorage from now on. */
function storageWrites() {
  const spy = vi.spyOn(Storage.prototype, "setItem");
  return {
    values: () => spy.mock.calls.map(([, value]) => String(value)),
    restore: () => spy.mockRestore(),
  };
}

/** Restores `draft` and opens the form once the user is in. The
 * reads fail unless `read` serves them (the bootstrap key selector's
 * key list). */
async function openForm(
  draft: object = {},
  read?: (type: string, params: unknown) => Promise<unknown>,
) {
  window.localStorage.setItem(
    DRAFT_KEY,
    JSON.stringify({ ...EMPTY, ...draft }),
  );
  mocks.read.mockImplementation(
    read ??
      (async (type) => {
        throw new Error(`unexpected read ${type}`);
      }),
  );
  mocks.write.mockResolvedValue({});
  renderApp(<CreateProvider />);
  fireEvent.click(screen.getByRole("button", { name: "Create Provider" }));
  await screen.findByLabelText(/^Name/);
  // The credential source's description names the rule until the
  // user is known to be an admin.
  if (mocks.admin.value) {
    await waitFor(() =>
      expect(screen.queryByText(/Only an admin/)).not.toBeInTheDocument(),
    );
  } else {
    await screen.findAllByText(/Only an admin/);
  }
}

/** The form's submit button (the popover's trigger shares its name). */
const submit = () =>
  screen
    .getAllByRole("button", { name: "Create Provider" })
    .find((button) => button.getAttribute("type") === "submit")!;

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

/** The one write's params. */
const sent = () => mocks.write.mock.calls[0][1] as Record<string, unknown>;

describe("CreateProvider per kind payloads", () => {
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
      namespace: "admin",
      kv_mount: "teams/a",
      auth_mount: "auth/team-approle",
    });
    expect(screen.queryByLabelText(/^API Key/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Vault Namespace/)).not.toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateProvider",
        expect.objectContaining({
          kind: "Cicada",
          endpoint: "https://cicada.test",
          credential: SIGNING_KEY,
          encryption_key: "enckey_bootstrap",
          cache_ttl_secs: 120,
          poll_interval_secs: 300,
        }),
      ),
    );
    expect(sent()).toMatchObject({
      auth_endpoint: undefined,
      kms_id: undefined,
      credential_id: undefined,
      certificate: undefined,
      certificate_key: undefined,
      token_path: undefined,
      certificate_path: undefined,
      certificate_key_path: undefined,
      namespace: undefined,
      kv_mount: undefined,
      auth_mount: undefined,
    });
  });

  it("sends the trimmed API key in API key mode", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "https://cicada.test",
      encryption_key: "enckey_bootstrap",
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
        "CreateProvider",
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

  it("refuses a credential of the other auth mode", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "https://cicada.test",
      credential_id: "K_a_K",
      encryption_key: "enckey_bootstrap",
    });
    fireEvent.change(screen.getByLabelText(/^API Secret/), {
      target: { value: "K_a_K:S_a_S" },
    });
    expect(await screen.findByText(/goes in its own field/)).toBeVisible();
    expect(submit()).toBeDisabled();
  });

  it("hides the OvhKms mTLS PEMs, which may carry the private key", async () => {
    await openForm({ kind: "OvhKms", encryption_key: "enckey_bootstrap" });
    for (const label of [
      /^mTLS Certificate \(PEM\)/,
      /^mTLS Certificate Key \(PEM\)/,
    ]) {
      const pem = screen.getByLabelText(label);
      expect(pem.tagName).toBe("TEXTAREA");
      expect(pem).not.toHaveAttribute("data-revealed");
      expect(pem).toHaveAttribute("spellcheck", "false");
      expect(pem).toHaveAttribute("autocomplete", "off");
    }
    expect(screen.getAllByRole("button", { name: "Show value" })).toHaveLength(
      2,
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
    // OVH KMS serves keys only: neither interval shows.
    expect(screen.queryByLabelText(/^Cache TTL/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Poll Interval/)).not.toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateProvider",
        expect.objectContaining({
          kind: "OvhKms",
          kms_id: "kms-domain",
          credential: "ovh-bearer-token",
        }),
      ),
    );
    expect(sent()).toMatchObject({
      credential_id: undefined,
      auth_endpoint: undefined,
      jwt_path: undefined,
      cache_ttl_secs: undefined,
      poll_interval_secs: undefined,
    });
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
        "CreateProvider",
        expect.objectContaining({
          kind: "OvhKms",
          kms_id: "kms-domain",
          credential_id: "service-account-client-id",
          auth_endpoint: "https://ca.ovh.com/auth/oauth2/token",
          credential: "client-secret",
        }),
      ),
    );
    expect(sent()).toMatchObject({
      certificate: undefined,
      certificate_key: undefined,
      jwt_path: undefined,
    });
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

  it("sends a Git host's token with the poll interval, no cache TTL", async () => {
    await openForm({
      kind: "Git",
      endpoint: "https://github.com",
      credential: "github_pat_abc",
      encryption_key: "enckey_bootstrap",
      cache_ttl_secs: "30",
      poll_interval_secs: "60",
    });
    expect(screen.getByLabelText(/^Https Token/)).toBeVisible();
    expect(screen.getByLabelText(/^Poll Interval/)).toBeVisible();
    expect(screen.queryByLabelText(/^Cache TTL/)).not.toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateProvider",
        expect.objectContaining({
          kind: "Git",
          endpoint: "https://github.com",
          credential: "github_pat_abc",
          encryption_key: "enckey_bootstrap",
          poll_interval_secs: 60,
        }),
      ),
    );
    expect(sent()).toMatchObject({
      credential_id: undefined,
      cache_ttl_secs: undefined,
      token_path: undefined,
    });
  });

  it("sends a public git host without a credential", async () => {
    await openForm({
      kind: "Git",
      endpoint: "https://github.com",
      credential_source: "None",
      // Left over from a database draft: never sent.
      credential: "github_pat_abc",
      encryption_key: "enckey_bootstrap",
    });
    expect(screen.queryByLabelText(/^Https Token/)).not.toBeInTheDocument();
    expect(screen.queryByText("Bootstrap Key")).not.toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    expect(sent()).toMatchObject({
      kind: "Git",
      credential: undefined,
      encryption_key: undefined,
      token_path: undefined,
      poll_interval_secs: 300,
    });
  });

  it("preselects the default key for a database-stored credential", async () => {
    const KEYS = [
      { id: "k1", name: "key-one", initialized: true, default: false },
      { id: "k2", name: "key-two", initialized: true, default: true },
    ];
    await openForm(
      {
        kind: "Git",
        endpoint: "https://github.com",
        credential: "github_pat_abc",
      },
      async (type, params) => {
        switch (type) {
          case "ListEncryptionKeys":
            return KEYS;
          case "GetEncryptionKey":
            return KEYS.find((key) => key.id === (params as { id: string }).id);
          default:
            throw new Error(`unexpected read ${type}`);
        }
      },
    );
    // The selector picks the default key, like the environment and
    // filesystem forms.
    expect(
      await screen.findByRole("button", { name: "Bootstrap Key key-two" }),
    ).toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateProvider",
        expect.objectContaining({
          kind: "Git",
          credential: "github_pat_abc",
          encryption_key: "k2",
        }),
      ),
    );
  });

  it("submits a database-stored credential without a key: the default applies", async () => {
    // No key to pick (the list fails): the server seals the
    // credential under the default key.
    await openForm({
      kind: "Git",
      endpoint: "https://github.com",
      credential: "github_pat_abc",
    });
    expect(screen.getByText("Bootstrap Key")).toBeVisible();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    expect(sent()).toMatchObject({
      kind: "Git",
      credential: "github_pat_abc",
      encryption_key: undefined,
    });
  });

  it("offers no workload identity on OvhKms, nor on Git", async () => {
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
    expect(
      screen.queryByRole("option", { name: /None/ }),
    ).not.toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("option", { name: "Encrypted on Database" }),
    );
    await pick("OVH KMS", "Git");
    fireEvent.click(select("Encrypted on Database"));
    await screen.findByRole("option", { name: "None (Public Repository)" });
    expect(
      screen.queryByRole("option", { name: /Workload Identity/ }),
    ).not.toBeInTheDocument();
  });
});

describe("CreateProvider kind switch", () => {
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
    expect(screen.getByLabelText(/^AppRole Role ID/)).toHaveValue("");
    fireEvent.change(screen.getByLabelText(/^Vault Namespace/), {
      target: { value: "admin" },
    });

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

  it("re-checks a git token under the Cicada rules, and clears a bad api key on the way out", async () => {
    await openForm({
      kind: "Git",
      endpoint: "https://cicada.test",
      encryption_key: "enckey_bootstrap",
    });
    fireEvent.change(await screen.findByLabelText(/^Https Token/), {
      target: { value: "github_pat_abc" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());

    // A git token is no Cicada API secret: shown, not just a
    // disabled Create. The empty API key shows nothing yet.
    await pick("Git", "Cicada");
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
    await pick("Cicada", "Git");
    await waitFor(() =>
      expect(
        screen.queryByText(/the credential is the API key's secret/),
      ).not.toBeInTheDocument(),
    );
    await waitFor(() => expect(submit()).toBeEnabled());

    // The invalid API key was cleared on the way out: back on Cicada
    // its empty field shows no stale error.
    await pick("Git", "Cicada");
    expect(await screen.findByLabelText(/^API Key/)).toHaveValue("");
    expect(screen.queryByText(/remote key id/)).not.toBeInTheDocument();
  });

  it("moves off the None credential source for a kind without it", async () => {
    await openForm({ kind: "Git", credential_source: "None" });
    expect(select("None (Public Repository)")).toBeVisible();
    await pick("Git", "Cicada");
    await waitFor(() => select("Encrypted on Database"));
    expect(screen.getByLabelText(/^Cicada Core Address/)).toBeVisible();
    expect(select("API Key")).toBeVisible();
    fireEvent.click(select("Encrypted on Database"));
    await screen.findByRole("option", { name: "Encrypted on Database" });
    expect(
      screen.queryByRole("option", { name: "None (Public Repository)" }),
    ).not.toBeInTheDocument();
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

describe("CreateProvider endpoints", () => {
  it("refuses a local git endpoint from anyone but an admin", async () => {
    mocks.admin.value = false;
    await openForm({ kind: "Git", credential_source: "None" });
    const endpoint = screen.getByLabelText(/^Endpoint/);
    fireEvent.change(endpoint, { target: { value: "/srv/git" } });
    expect(
      await screen.findByText(
        "Only an admin can use a local path endpoint (anything but an https url).",
      ),
    ).toBeVisible();
    expect(submit()).toBeDisabled();
    fireEvent.change(endpoint, { target: { value: "https://github.com" } });
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("refuses a credential in the endpoint url, and never stores it", async () => {
    await openForm({ kind: "Git", credential_source: "None" });
    fireEvent.change(screen.getByLabelText(/^Endpoint/), {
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

  it("lets an admin use a local git endpoint", async () => {
    await openForm({ kind: "Git", credential_source: "None" });
    fireEvent.change(screen.getByLabelText(/^Endpoint/), {
      target: { value: "file:///srv/git" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
  });

  it("refuses a local Cicada endpoint, even from an admin", async () => {
    await openForm({
      kind: "Cicada",
      endpoint: "https://cicada.test",
      credential_id: "K_a_K",
      encryption_key: "enckey_bootstrap",
    });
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

  it("warns of a plain http Cicada endpoint, per auth mode", async () => {
    await openForm({
      kind: "Cicada",
      auth_mode: "ApiKey",
      endpoint: "http://cicada.test",
    });
    expect(
      await screen.findByText(
        /the API secret, the API tokens and the key material, secret values and file contents/,
      ),
    ).toBeVisible();
    expect(screen.getByText("Unencrypted endpoint")).toBeVisible();
    await pick("API Key", "Signing Key");
    await waitFor(() =>
      expect(
        screen.queryByText(/the API secret, the API tokens/),
      ).not.toBeInTheDocument(),
    );
    expect(
      screen.getByText(
        /Plain http: the key material, secret values and file contents travel unencrypted/,
      ),
    ).toBeVisible();
  });

  it("warns of a plain http KMS endpoint, and never of a git host's", async () => {
    await openForm({ kind: "Vault", endpoint: "http://bao.internal:8200" });
    expect(
      await screen.findByText(
        /the credential and the key material and the secret values travel unencrypted/,
      ),
    ).toBeVisible();
    // Git's http endpoint is the server's to refuse.
    await pick("Vault / OpenBao", "Git");
    await waitFor(() =>
      expect(
        screen.queryByText("Unencrypted endpoint"),
      ).not.toBeInTheDocument(),
    );
  });

  it("refuses a poll interval over 100 years", async () => {
    await openForm({
      kind: "Git",
      endpoint: "https://github.com",
      credential_source: "None",
    });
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
});

describe("CreateProvider host paths", () => {
  it("keeps a restored token file draft from anyone but an admin", async () => {
    mocks.admin.value = false;
    await openForm({
      kind: "Git",
      endpoint: "https://github.com",
      credential_source: "File",
      token_path: "/etc/cicada/core.config.toml",
    });
    expect(screen.queryByLabelText(/Token File Path/)).not.toBeInTheDocument();
    expect(submit()).toBeDisabled();
  });

  it("lets an admin read the token from a file", async () => {
    await openForm({
      kind: "Git",
      endpoint: "https://github.com",
      credential_source: "File",
      token_path: "/run/secrets/git-token",
    });
    expect(screen.getByLabelText(/Token File Path/)).toBeEnabled();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateProvider",
        expect.objectContaining({
          kind: "Git",
          token_path: "/run/secrets/git-token",
          credential: undefined,
          encryption_key: undefined,
        }),
      ),
    );
  });
});

describe("CreateProvider workload identity", () => {
  it("is an admin's: anyone else cannot pick it", async () => {
    mocks.admin.value = false;
    await openForm({ kind: "Vault", endpoint: "https://vault.test" });
    fireEvent.click(select("Encrypted on Database"));
    const option = await screen.findByRole("option", {
      name: "Workload Identity (admin only)",
    });
    expect(option).toHaveAttribute("data-combobox-disabled", "true");
  });

  it("keeps a restored identity draft from anyone but an admin unsubmittable", async () => {
    mocks.admin.value = false;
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

  it("sends an admin's Vault identity: the token file path and role, no credential", async () => {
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
    expect(screen.queryByText("Bootstrap Key")).not.toBeInTheDocument();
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
        "CreateProvider",
        expect.objectContaining({
          kind: "Vault",
          endpoint: "https://vault.test",
          auth_mount: "auth/kubernetes-prod",
          jwt_path: "/var/run/secrets/tokens/cicada",
          role: "cicada",
        }),
      ),
    );
    expect(sent()).toMatchObject({
      credential_id: undefined,
      credential: undefined,
      encryption_key: undefined,
      token_path: undefined,
      federation_idp: undefined,
      federation_protocol: undefined,
      project_id: undefined,
    });
  });

  it("sends an admin's Barbican identity, with its companions and no credential", async () => {
    await openForm({
      kind: "Barbican",
      endpoint: "https://keymanager.test",
      auth_endpoint: "https://keystone.test",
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
        "CreateProvider",
        expect.objectContaining({
          kind: "Barbican",
          auth_endpoint: "https://keystone.test",
          jwt_path: "/var/run/secrets/tokens/cicada",
          federation_idp: "k8s",
          project_id: "project-1",
        }),
      ),
    );
    expect(sent()).toMatchObject({
      credential_id: undefined,
      credential: undefined,
      encryption_key: undefined,
      token_path: undefined,
      federation_protocol: undefined,
      role: undefined,
    });
  });

  it("hides the Cicada auth and api key, warning of http with the identity token", async () => {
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
        /the workload identity token, the API tokens and the key material, secret values and file contents travel unencrypted/,
      ),
    ).toBeVisible();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateProvider",
        expect.objectContaining({
          kind: "Cicada",
          credential_id: undefined,
          credential: undefined,
          jwt_path: "/var/run/secrets/tokens/cicada",
        }),
      ),
    );
  });

  it("keeps the identity's path and companions in the draft", async () => {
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

describe("CreateProvider Vault settings", () => {
  /** Opens a Vault draft with its address and bootstrap key, and
   * fills the token. */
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

  it("sends the namespace and the mounts, with the cache TTL", async () => {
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
    fireEvent.change(screen.getByLabelText(/^Cache TTL/), {
      target: { value: "0" },
    });
    // Vault serves no filesystems: no poll interval.
    expect(screen.queryByLabelText(/^Poll Interval/)).not.toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateProvider",
        expect.objectContaining({
          kind: "Vault",
          namespace: "admin/team-a",
          kv_mount: "teams/a",
          auth_mount: "auth/team-approle",
          cache_ttl_secs: 0,
        }),
      ),
    );
    expect(sent()).toMatchObject({ poll_interval_secs: undefined });
  });

  it("leaves unset ones out", async () => {
    await openVault();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    expect(sent()).toMatchObject({
      namespace: undefined,
      kv_mount: undefined,
      auth_mount: undefined,
      cache_ttl_secs: 120,
    });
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
      encryption_key: "enckey_bootstrap",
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
    expect(sent()).toMatchObject({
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

describe("CreateProvider draft", () => {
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

  it("never persists a git token", async () => {
    await openForm({
      kind: "Git",
      endpoint: "https://github.com",
      encryption_key: "enckey_bootstrap",
    });
    fireEvent.change(screen.getByLabelText(/^Https Token/), {
      target: { value: "github_pat_secret" },
    });
    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: "github" },
    });
    await waitFor(() =>
      expect(JSON.parse(window.localStorage.getItem(DRAFT_KEY)!).name).toBe(
        "github",
      ),
    );
    expect(window.localStorage.getItem(DRAFT_KEY)).not.toContain(
      "github_pat_secret",
    );
  });
});
