import { installDomShims, renderApp } from "@/test/render";
import { CREDENTIAL_ID_REENTRY_ERROR } from "@/lib/cicada";
import { ENDPOINT_REENTRY_ERROR } from "@/lib/endpoint-reentry";
import { HOST_PATH_SUPER_ADMIN } from "@/lib/host-paths";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import KeyProviderPage from "./key-provider";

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
// The sections around the config have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/resource-selector", () => ({ default: () => null }));
vi.mock("@/pages/encryption/keys", () => ({
  EncryptionKeysTable: () => null,
}));

const ENDPOINT = "https://vault.test";

/** A Vault provider holding an inline credential. */
const PROVIDER = {
  id: "kp1",
  name: "provider-one",
  kind: Types.KeyProviderKind.Vault,
  endpoint: ENDPOINT,
  credential_set: true,
  encryption_key: "boot",
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as Types.KeyProviderRecord;

/** The same provider reading its token from a file on the host. */
const FILE_PROVIDER = {
  ...PROVIDER,
  credential_set: false,
  encryption_key: undefined,
  token_path: "/run/vault-token",
} as Types.KeyProviderRecord;

const key = (over: Partial<Types.EncryptionKeyEntity>) =>
  ({
    id: "k",
    name: "k",
    kind: Types.EncryptionKeyKind.Database,
    ...over,
  }) as Types.EncryptionKeyEntity;

/** An app key loading through PROVIDER. */
const APP_ON_PROVIDER = key({
  id: "app",
  name: "app-key",
  app: true,
  kind: Types.EncryptionKeyKind.External,
  provider: PROVIDER.id,
});

function serve(
  provider: Types.KeyProviderRecord,
  keys: Types.EncryptionKeyEntity[] = [key({ id: "app", app: true })],
  archived: Types.EncryptionKeyEntity[] = [],
) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetKeyProvider":
        return provider;
      case "ListEncryptionKeys":
        return keys;
      case "ListArchivedEncryptionKeys":
        return archived;
      case "ListKeyProviders":
        return [provider];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

function renderProvider() {
  renderApp(<KeyProviderPage />, {
    path: "/key-providers/:keyProvider",
    at: "/key-providers/kp1",
  });
}

/** The endpoint input of the config, once the user is in (the
 * config enables for admins). */
async function endpointInput() {
  const input = (await screen.findByDisplayValue(ENDPOINT)) as HTMLInputElement;
  await waitFor(() => expect(input).toBeEnabled());
  return input;
}

/** Save the config: its Save button, then the confirm dialog's. */
async function save() {
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.superAdmin.value = false;
});

describe("KeyProviderPage endpoint changes", () => {
  it("asks for the credential again before sending a new endpoint", async () => {
    serve(PROVIDER);
    mocks.write.mockResolvedValue(PROVIDER);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.other" },
    });
    expect(
      await screen.findByText("Enter the credential again"),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: ENDPOINT_REENTRY_ERROR,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    // With the credential entered, the notice goes and the save
    // carries both.
    fireEvent.change(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
      { target: { value: "new-token" } },
    );
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateKeyProvider",
        expect.objectContaining({
          id: "kp1",
          endpoint: "https://vault.other",
          credential: "new-token",
        }),
      ),
    );
  });

  it("never shows the credential in the confirm dialog", async () => {
    serve(PROVIDER);
    renderProvider();
    await endpointInput();
    fireEvent.change(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
      { target: { value: "new-token" } },
    );
    fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByText(/new-token/)).not.toBeInTheDocument();
    expect(within(dialog).getByText("••••••••")).toBeInTheDocument();
  });

  it("tells a plain admin to enter a file credential inline", async () => {
    serve(FILE_PROVIDER);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.other" },
    });
    expect(
      await screen.findByText(
        /read from a file on the Core host, which only a super admin can point the provider at/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Send the Credential File Path Again"),
    ).not.toBeInTheDocument();
  });

  it("lets a super admin send the credential file path again", async () => {
    mocks.superAdmin.value = true;
    serve(FILE_PROVIDER);
    mocks.write.mockResolvedValue(FILE_PROVIDER);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.other" },
    });
    const label = await screen.findByText(
      "Send the Credential File Path Again",
    );
    let input: HTMLInputElement | null = null;
    let node: HTMLElement | null = label;
    while (node && !input) {
      input = node.querySelector("input[type='checkbox']");
      node = node.parentElement;
    }
    fireEvent.click(input!);
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        endpoint: "https://vault.other",
        token_path: "/run/vault-token",
        certificate_path: undefined,
        certificate_key_path: undefined,
      }),
    );
  });

  it("names the stored file path new ones leave behind", async () => {
    mocks.superAdmin.value = true;
    const ovhFiles = {
      ...FILE_PROVIDER,
      kind: Types.KeyProviderKind.OvhKms,
      kms_id: "kms-1",
      token_path: undefined,
      certificate_path: "/a.pem",
      certificate_key_path: "/a.key",
    } as Types.KeyProviderRecord;
    serve(ovhFiles);
    mocks.write.mockResolvedValue(ovhFiles);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://kms.other" },
    });
    const certificatePath = (await screen.findByDisplayValue(
      "/a.pem",
    )) as HTMLInputElement;
    await waitFor(() => expect(certificatePath).toBeEnabled());
    fireEvent.change(certificatePath, { target: { value: "/b.pem" } });
    const missing =
      /set or clear the Certificate Key File Path \(\/a\.key\) too/;
    expect(await screen.findByText(missing)).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: expect.stringMatching(missing),
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    // The key path cleared too: nothing stored reaches the new
    // endpoint.
    fireEvent.change(screen.getByDisplayValue("/a.key"), {
      target: { value: "" },
    });
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        endpoint: "https://kms.other",
        token_path: undefined,
        certificate_path: "/b.pem",
        certificate_key_path: "",
      }),
    );
  });

  it("sends an OVH KMS provider only the parts entered", async () => {
    const ovh = {
      ...PROVIDER,
      kind: Types.KeyProviderKind.OvhKms,
      kms_id: "kms-1",
    } as Types.KeyProviderRecord;
    serve(ovh);
    mocks.write.mockResolvedValue(ovh);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://kms.other" },
    });
    expect(
      await screen.findByText(
        /^The new endpoint gets only the parts entered below/,
      ),
    ).toBeInTheDocument();
    fireEvent.change(
      screen.getByPlaceholderText(
        "Personal Access Token or service account access token",
      ),
      { target: { value: "new-token" } },
    );
    await save();
    // The stored certificate is cleared, not kept next to the token.
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateKeyProvider",
        expect.objectContaining({
          endpoint: "https://kms.other",
          credential: "new-token",
          certificate: "",
        }),
      ),
    );
  });

  it("lets a provider without a credential move freely", async () => {
    const bare = { ...PROVIDER, credential_set: false };
    serve(bare);
    mocks.write.mockResolvedValue(bare);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.other" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        endpoint: "https://vault.other",
      }),
    );
    expect(
      screen.queryByText("Enter the credential again"),
    ).not.toBeInTheDocument();
  });
});

describe("KeyProviderPage Cicada providers", () => {
  /** A Cicada provider in api key mode, holding its secret inline. */
  const CICADA = {
    ...PROVIDER,
    kind: Types.KeyProviderKind.Cicada,
    endpoint: "https://cicada.test",
    credential_id: "K_a_K",
  } as Types.KeyProviderRecord;

  const SIGNING_KEY =
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

  /** A select's input, by the value it shows (its hidden input
   * holds the value too). */
  const select = async (value: string) => {
    const inputs = await screen.findAllByDisplayValue(value);
    return inputs.find((input) => input.getAttribute("type") !== "hidden")!;
  };

  it("asks for the credential again for an auth mode switch", async () => {
    serve(CICADA);
    mocks.write.mockResolvedValue(CICADA);
    renderProvider();
    // The details show the auth; the OVH KMS / Barbican rows and
    // inputs stay hidden, and Test stays.
    expect(await screen.findByText("API Key K_a_K")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Test Provider" })).toBeVisible();
    expect(screen.queryByText("KMS ID")).not.toBeInTheDocument();
    expect(
      screen.queryByText("Keystone Auth Endpoint"),
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/mTLS Certificate/)).not.toBeInTheDocument();
    const auth = await select("API Key");
    await waitFor(() => expect(auth).toBeEnabled());
    fireEvent.click(auth);
    fireEvent.click(await screen.findByRole("option", { name: "Signing Key" }));
    expect(
      await screen.findByText(/The API key or the auth mode is changing/),
    ).toBeInTheDocument();
    // The api key input hides in signing key mode.
    expect(screen.queryByDisplayValue("K_a_K")).not.toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: CREDENTIAL_ID_REENTRY_ERROR,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    fireEvent.change(
      screen.getByPlaceholderText("MC4CAQAw… or -----BEGIN PRIVATE KEY-----"),
      { target: { value: SIGNING_KEY } },
    );
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        credential_id: "",
        credential: SIGNING_KEY,
        encryption_key: undefined,
      }),
    );
  });

  it("warns of a plain http endpoint", async () => {
    serve(CICADA);
    renderProvider();
    const endpoint = (await screen.findByDisplayValue(
      "https://cicada.test",
    )) as HTMLInputElement;
    await waitFor(() => expect(endpoint).toBeEnabled());
    expect(screen.queryByText("Unencrypted endpoint")).not.toBeInTheDocument();
    fireEvent.change(endpoint, { target: { value: "http://cicada.test" } });
    expect(
      await screen.findByText(
        /Plain http: the API secret, the API tokens and the key material/,
      ),
    ).toBeInTheDocument();
  });
});

describe("KeyProviderPage workload identity", () => {
  const PATH = "/var/run/secrets/tokens/cicada";
  /** A Cicada provider on a workload identity. */
  const IDENTITY = {
    ...PROVIDER,
    kind: Types.KeyProviderKind.Cicada,
    endpoint: "https://cicada.test",
    credential_set: false,
    encryption_key: undefined,
    jwt_path: PATH,
  } as Types.KeyProviderRecord;
  const SIGNING_KEY =
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

  /** The token file path input, once the user is in. */
  async function pathInput() {
    const input = (await screen.findByDisplayValue(PATH)) as HTMLInputElement;
    await waitFor(() => expect(input).toBeEnabled());
    return input;
  }

  /** The remote Core's address input, once the user is in. */
  async function addressInput() {
    const input = (await screen.findByDisplayValue(
      "https://cicada.test",
    )) as HTMLInputElement;
    await waitFor(() => expect(input).toBeEnabled());
    return input;
  }

  it("shows the identity in the details, and no auth mode", async () => {
    serve(IDENTITY);
    renderProvider();
    expect(
      await screen.findByText(`Workload identity: ${PATH}`),
    ).toBeInTheDocument();
    expect(screen.getByText("Workload Identity")).toBeInTheDocument();
    // Neither the Auth select nor the api key: the token is
    // exchanged at the remote.
    await pathInput();
    expect(screen.queryByDisplayValue("Signing Key")).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue("API Key")).not.toBeInTheDocument();
    expect(screen.queryByText("Signing Key")).not.toBeInTheDocument();
  });

  it("lets a super admin change the token file path", async () => {
    mocks.superAdmin.value = true;
    serve(IDENTITY);
    mocks.write.mockResolvedValue(IDENTITY);
    renderProvider();
    fireEvent.change(await pathInput(), {
      target: { value: "/run/other-token" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        jwt_path: "/run/other-token",
      }),
    );
  });

  it("lets a plain admin only clear it, with a credential", async () => {
    serve(IDENTITY);
    mocks.write.mockResolvedValue(IDENTITY);
    renderProvider();
    const path = await pathInput();
    fireEvent.change(path, { target: { value: "/run/other-token" } });
    expect(await screen.findByText(HOST_PATH_SUPER_ADMIN)).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: HOST_PATH_SUPER_ADMIN,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    // Blanked: a credential has to come along.
    fireEvent.change(path, { target: { value: "" } });
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: expect.stringMatching(/^Clearing the workload identity/),
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();
    // Off the identity, the Auth select shows (signing key: nothing
    // is stored to tell) with the credential input.
    const credential = await screen.findByPlaceholderText(
      "MC4CAQAw… or -----BEGIN PRIVATE KEY-----",
    );
    fireEvent.change(credential, { target: { value: SIGNING_KEY } });
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        credential: SIGNING_KEY,
        certificate: undefined,
        certificate_key: undefined,
        encryption_key: undefined,
        jwt_path: "",
      }),
    );
  });

  it("switches off the identity with a credential alone", async () => {
    serve(IDENTITY);
    mocks.write.mockResolvedValue(IDENTITY);
    renderProvider();
    const path = await pathInput();
    // No auth mode applies yet: the credential input reads neutrally.
    expect(screen.getByText("New Credential")).toBeInTheDocument();
    fireEvent.change(
      screen.getByPlaceholderText("API secret, or a signing key's private key"),
      { target: { value: SIGNING_KEY } },
    );
    // The identity input greys out, the Auth select appears, and the
    // input reads as the mode's.
    await waitFor(() => expect(path).toBeDisabled());
    expect(screen.getByDisplayValue("Signing Key")).toBeInTheDocument();
    expect(
      screen.getByPlaceholderText("MC4CAQAw… or -----BEGIN PRIVATE KEY-----"),
    ).toHaveValue(SIGNING_KEY);
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateKeyProvider",
        expect.objectContaining({ credential: SIGNING_KEY, jwt_path: "" }),
      ),
    );
  });

  it("asks for the token file path again for a new endpoint", async () => {
    mocks.superAdmin.value = true;
    serve(IDENTITY);
    mocks.write.mockResolvedValue(IDENTITY);
    renderProvider();
    fireEvent.change(await addressInput(), {
      target: { value: "https://cicada.other" },
    });
    expect(
      await screen.findByText(
        /never presents the stored workload identity token to a new endpoint/,
      ),
    ).toBeInTheDocument();
    const label = await screen.findByText(
      "Send the Workload Identity Token File Path Again",
    );
    let input: HTMLInputElement | null = null;
    let node: HTMLElement | null = label;
    while (node && !input) {
      input = node.querySelector("input[type='checkbox']");
      node = node.parentElement;
    }
    fireEvent.click(input!);
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        endpoint: "https://cicada.other",
        jwt_path: PATH,
      }),
    );
  });

  it("tells a plain admin the identity file is a super admin's to resend", async () => {
    serve(IDENTITY);
    renderProvider();
    fireEvent.change(await addressInput(), {
      target: { value: "https://cicada.other" },
    });
    expect(
      await screen.findByText(
        /token file on the Core host is a super admin's to point the provider at/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Send the Workload Identity Token File Path Again"),
    ).not.toBeInTheDocument();
  });

  it("keeps the identity input from a plain admin on a provider without one", async () => {
    serve(PROVIDER);
    renderProvider();
    await endpointInput();
    const path = screen.getByPlaceholderText("/var/run/secrets/tokens/cicada");
    expect(path).toBeDisabled();
    expect(
      screen.queryByRole("textbox", { name: "Role" }),
    ).not.toBeInTheDocument();
  });

  it("lets a super admin switch a Vault provider to an identity, asking its role", async () => {
    mocks.superAdmin.value = true;
    serve(PROVIDER);
    mocks.write.mockResolvedValue(PROVIDER);
    renderProvider();
    await endpointInput();
    const path = screen.getByPlaceholderText("/var/run/secrets/tokens/cicada");
    await waitFor(() => expect(path).toBeEnabled());
    fireEvent.change(path, { target: { value: PATH } });
    // The credential inputs grey out, the role shows.
    await waitFor(() =>
      expect(
        screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
      ).toBeDisabled(),
    );
    const role = await screen.findByRole("textbox", { name: "Role" });
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: "'jwt_path' on a Vault provider needs 'role'",
        color: "red",
      }),
    );
    fireEvent.change(role, { target: { value: "cicada" } });
    fireEvent.click(
      within(await screen.findByRole("dialog")).getByRole("button", {
        name: "Save",
      }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateKeyProvider", {
        id: "kp1",
        jwt_path: PATH,
        role: "cicada",
      }),
    );
  });
});

describe("KeyProviderPage super admin gate", () => {
  it("locks the config of a provider the app key loads through", async () => {
    serve(PROVIDER, [APP_ON_PROVIDER]);
    renderProvider();
    expect(
      await screen.findByText(
        /^The app key 'app-key' loads through this provider: only a super admin/,
      ),
    ).toBeInTheDocument();
    expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled();
  });

  it("leaves it to a super admin", async () => {
    mocks.superAdmin.value = true;
    serve(PROVIDER, [APP_ON_PROVIDER]);
    renderProvider();
    await endpointInput();
    expect(screen.queryByText("Super admin only")).not.toBeInTheDocument();
    // The chain is not even walked.
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListKeyProviders",
      expect.anything(),
    );
  });

  it("keeps a 403 the lists could not foresee in view", async () => {
    serve(PROVIDER);
    const refusal =
      "Only a super admin can update the connection or credential of a key provider the app secrets load through ('holder' loads through it)";
    mocks.write.mockRejectedValue({ status: 403, result: { error: refusal } });
    renderProvider();
    fireEvent.change(
      await screen.findByPlaceholderText("Vault token (or AppRole secret id)"),
      { target: { value: "new-token" } },
    );
    await save();
    expect(await screen.findByText("Super admin only")).toBeInTheDocument();
    expect(screen.getByText(refusal)).toBeInTheDocument();
    // The draft is dropped and the config locked.
    await waitFor(() =>
      expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled(),
    );
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});

describe("KeyProviderPage keys living on the provider", () => {
  /** An External key on PROVIDER (not the app key). */
  const ON_PROVIDER = key({
    id: "on",
    name: "on-provider",
    kind: Types.EncryptionKeyKind.External,
    provider: PROVIDER.id,
  });
  const LOCKED = /encryption keys live on this provider/;
  const credentialInput = () =>
    screen.getByPlaceholderText("Vault token (or AppRole secret id)");

  it("locks the connection and credential of a provider a key lives on", async () => {
    serve(PROVIDER, [ON_PROVIDER]);
    renderProvider();
    expect((await screen.findAllByText(LOCKED)).length).toBeGreaterThan(0);
    expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled();
    expect(credentialInput()).toBeDisabled();
    // Only those fields: renaming and the bootstrap key move stay
    // open, so the config itself is not locked.
    expect(screen.queryByText("Super admin only")).not.toBeInTheDocument();
  });

  it("counts an archived key living on it", async () => {
    serve(PROVIDER, [], [{ ...ON_PROVIDER, archived: "2026-09-23T11:00:00Z" }]);
    renderProvider();
    expect((await screen.findAllByText(LOCKED)).length).toBeGreaterThan(0);
    expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled();
  });

  it("leaves a provider no key lives on open", async () => {
    serve(
      PROVIDER,
      [key({ id: "elsewhere", provider: "kp2" })],
      [{ ...ON_PROVIDER, provider: "kp2", archived: "2026-09-23T11:00:00Z" }],
    );
    renderProvider();
    await endpointInput();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith(
        "ListArchivedEncryptionKeys",
        expect.anything(),
      ),
    );
    expect(credentialInput()).toBeEnabled();
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });

  it("leaves it to a super admin", async () => {
    mocks.superAdmin.value = true;
    serve(PROVIDER, [ON_PROVIDER]);
    renderProvider();
    await endpointInput();
    expect(credentialInput()).toBeEnabled();
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });
});

describe("KeyProviderPage switching providers", () => {
  it("starts the next provider from its own record", async () => {
    const other = {
      ...PROVIDER,
      id: "kp2",
      name: "provider-two",
      endpoint: "https://vault.two",
    } as Types.KeyProviderRecord;
    mocks.read.mockImplementation(async (type, params) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetKeyProvider":
          return (params as { id: string }).id === other.id ? other : PROVIDER;
        case "ListEncryptionKeys":
        case "ListArchivedEncryptionKeys":
          return [];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    const { navigate } = renderApp(<KeyProviderPage />, {
      path: "/key-providers/:keyProvider",
      at: "/key-providers/kp1",
    });
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.typed" },
    });
    fireEvent.change(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
      { target: { value: "typed-token" } },
    );

    // The omni search links straight to the other provider.
    await navigate("/key-providers/kp2");
    const endpoint = (await screen.findByDisplayValue(
      "https://vault.two",
    )) as HTMLInputElement;
    await waitFor(() => expect(endpoint).toBeEnabled());
    expect(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
    ).toHaveValue("");
    expect(screen.queryByDisplayValue("typed-token")).not.toBeInTheDocument();
    expect(
      screen.queryByText("Enter the credential again"),
    ).not.toBeInTheDocument();
  });
});
