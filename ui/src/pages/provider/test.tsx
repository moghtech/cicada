import { installDomShims, renderApp } from "@/test/render";
import { CREDENTIAL_ID_REENTRY_ERROR } from "@/lib/cicada";
import { ENDPOINT_REENTRY_ERROR } from "@/lib/endpoint-reentry";
import { HOST_PATH_ADMIN } from "@/lib/host-paths";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import ProviderPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** Whether the user is an admin (every capability and the
   * admin-only powers). */
  admin: { value: true },
  /** What a non-admin holds (`GetMyAccess`). */
  grants: [] as { capability: string; all: boolean; ids: string[] }[],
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
        admin: mocks.admin.value,
      }),
    }),
  };
});
// The sections around the config have their own reads and no part
// in these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));
// The bootstrap key selector as a button picking one key.
vi.mock("@/components/resource-selector", async () => {
  const { createElement } = await import("react");
  return {
    default: ({
      type,
      onSelect,
      disabled,
    }: {
      type: string;
      onSelect?: (id: string) => void;
      disabled?: boolean;
    }) =>
      type === "EncryptionKey"
        ? createElement(
            "button",
            { type: "button", disabled, onClick: () => onSelect?.("boot") },
            "Select bootstrap key",
          )
        : null,
  };
});
vi.mock("@/pages/encryption/keys", () => ({
  EncryptionKeysTable: () => <p>keys table</p>,
}));
vi.mock("@/pages/environments/mappings", () => ({
  default: () => <p>mappings table</p>,
}));
vi.mock("@/pages/filesystems/filesystems", () => ({
  FilesystemsTable: () => <p>filesystems table</p>,
}));

const { OvhKms, Barbican, Vault, Cicada, Git } = Types.ProviderKind;
const { EncryptionKeys, Secrets, Filesystems } = Types.ProviderResource;

const ENDPOINT = "https://vault.test";

const TIMESTAMPS = {
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
};

/** A Vault provider holding an inline credential. */
const PROVIDER = {
  id: "p1",
  name: "provider-one",
  kind: Vault,
  serves: [EncryptionKeys, Secrets],
  endpoint: ENDPOINT,
  credential_set: true,
  encryption_key: "boot",
  cache_ttl_secs: 120,
  ...TIMESTAMPS,
} as Types.ProviderRecord;

/** The same provider reading its token from a file on the host. */
const FILE_PROVIDER = {
  ...PROVIDER,
  credential_set: false,
  encryption_key: undefined,
  token_path: "/run/vault-token",
} as Types.ProviderRecord;

/** A Git provider holding an inline token. */
const GIT = {
  id: "p1",
  name: "github",
  kind: Git,
  serves: [Filesystems],
  endpoint: "https://github.test",
  poll_interval_secs: 300,
  credential_set: true,
  encryption_key: "k1",
  ...TIMESTAMPS,
} as unknown as Types.ProviderRecord;

/** A Cicada provider in api key mode, holding its secret inline. */
const CICADA = {
  ...PROVIDER,
  kind: Cicada,
  serves: [EncryptionKeys, Secrets, Filesystems],
  endpoint: "https://cicada.test",
  credential_id: "K_a_K",
  poll_interval_secs: 300,
} as Types.ProviderRecord;

const SIGNING_KEY =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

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
  provider: Types.ProviderRecord,
  keys: Types.EncryptionKeyEntity[] = [key({ id: "app", app: true })],
  archived: Types.EncryptionKeyEntity[] = [],
) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetProvider":
        return provider;
      case "ListEncryptionKeys":
        return keys;
      case "ListArchivedEncryptionKeys":
        return archived;
      case "ListProviders":
        return [provider];
      case "GetMyAccess":
        return { admin: mocks.admin.value, grants: mocks.grants };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockResolvedValue(provider);
}

/** A non-admin holding each of `capabilities` on the provider. */
function member(capabilities: string[]) {
  mocks.admin.value = false;
  mocks.grants = capabilities.map((capability) => ({
    capability,
    all: false,
    ids: ["p1"],
  }));
}

/** A non-admin who may change the provider's connection: what a
 * policy grants, which leaves out the admin-only powers (paths on the Core
 * host, the app key's load chain) and the custody of keys living on
 * the provider. */
function connector() {
  member(["provider:read", "provider:update", "provider:connect"]);
}

function renderProvider() {
  return renderApp(<ProviderPage />, {
    path: "/providers/:provider",
    at: "/providers/p1",
  });
}

/** An input of the config by its value, once the user is in (the
 * config enables for admins). */
async function input(value: string) {
  const found = (await screen.findByDisplayValue(value)) as HTMLInputElement;
  await waitFor(() => expect(found).toBeEnabled());
  return found;
}

/** The endpoint input of the config, once the user is in. */
const endpointInput = () => input(ENDPOINT);

/** Save the config: its Save button, then the confirm dialog's. */
async function save() {
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

/** Confirms the save dialog still open after a refused save. */
async function saveAgain() {
  fireEvent.click(
    within(await screen.findByRole("dialog")).getByRole("button", {
      name: "Save",
    }),
  );
}

/** A select's input, by the value it shows (its hidden input holds
 * the value too). */
const select = async (value: string) => {
  const inputs = await screen.findAllByDisplayValue(value);
  return inputs.find((input) => input.getAttribute("type") !== "hidden")!;
};

/** The checkbox of a config switch, by its label. */
async function toggle(label: string) {
  const text = await screen.findByText(label);
  let input: HTMLInputElement | null = null;
  let node: HTMLElement | null = text;
  while (node && !input) {
    input = node.querySelector("input[type='checkbox']");
    node = node.parentElement;
  }
  return input!;
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin.value = true;
  mocks.grants = [];
});

describe("ProviderPage sections", () => {
  it("shows what the provider serves, and the sections of it", async () => {
    serve(CICADA);
    renderProvider();
    expect(await screen.findByText("keys table")).toBeInTheDocument();
    expect(screen.getByText("mappings table")).toBeInTheDocument();
    expect(screen.getByText("filesystems table")).toBeInTheDocument();
    // The serves badges, in the details' Serves row (the sections
    // carry the same names).
    const serves = screen.getByText("Serves").parentElement!;
    for (const resource of ["Encryption Keys", "Secrets", "Filesystems"]) {
      expect(within(serves).getByText(resource)).toBeInTheDocument();
    }
    // Both tests, and the refresh.
    expect(screen.getByRole("button", { name: "Test Provider" })).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Test Filesystem" }),
    ).toBeVisible();
    expect(screen.getByRole("button", { name: "Refresh" })).toBeVisible();
    await input("https://cicada.test");
    expect(
      screen.getByRole("textbox", { name: "Cache TTL (seconds)" }),
    ).toBeVisible();
    expect(
      screen.getByRole("textbox", { name: "Poll Interval (seconds)" }),
    ).toBeVisible();
  });

  it("shows a KMS provider's keys and mappings, no filesystems", async () => {
    serve(PROVIDER);
    renderProvider();
    expect(await screen.findByText("keys table")).toBeInTheDocument();
    expect(screen.getByText("mappings table")).toBeInTheDocument();
    expect(screen.queryByText("filesystems table")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Refresh" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Test Repository|Test Filesystem/ }),
    ).not.toBeInTheDocument();
    await endpointInput();
    expect(
      screen.queryByRole("textbox", { name: "Poll Interval (seconds)" }),
    ).not.toBeInTheDocument();
  });

  it("tests a git host per repository, and refreshes it", async () => {
    serve(GIT);
    mocks.write.mockResolvedValue({ refs: ["HEAD", "refs/heads/main"] });
    renderProvider();
    expect(await screen.findByText("filesystems table")).toBeInTheDocument();
    expect(screen.queryByText("keys table")).not.toBeInTheDocument();
    expect(screen.queryByText("mappings table")).not.toBeInTheDocument();
    // A git host names no repository to reach: no TestProvider.
    expect(
      screen.queryByRole("button", { name: "Test Provider" }),
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Test Repository" }));
    fireEvent.change(await screen.findByPlaceholderText("org/configs"), {
      target: { value: "acme/configs" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Test" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("TestRepository", {
        provider: "p1",
        repo: "acme/configs",
      }),
    );
    expect(await screen.findByText("refs/heads/main")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RefreshProvider", { id: "p1" }),
    );
    await input("https://github.test");
    expect(
      screen.queryByRole("textbox", { name: "Cache TTL (seconds)" }),
    ).not.toBeInTheDocument();
  });
});

describe("ProviderPage endpoint changes", () => {
  it("asks for the credential again before sending a new endpoint", async () => {
    serve(PROVIDER);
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
    await saveAgain();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateProvider",
        expect.objectContaining({
          id: "p1",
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

  it("tells anyone but an admin to enter a file credential inline", async () => {
    connector();
    serve(FILE_PROVIDER);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.other" },
    });
    expect(
      await screen.findByText(
        /read from a file on the Core host, which only an admin can point the provider at/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Send the Credential File Path Again"),
    ).not.toBeInTheDocument();
  });

  it("lets an admin send the credential file path again", async () => {
    serve(FILE_PROVIDER);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.other" },
    });
    fireEvent.click(await toggle("Send the Credential File Path Again"));
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        endpoint: "https://vault.other",
        token_path: "/run/vault-token",
        certificate_path: undefined,
        certificate_key_path: undefined,
      }),
    );
  });

  it("names the stored file path new ones leave behind", async () => {
    const ovhFiles = {
      ...FILE_PROVIDER,
      kind: OvhKms,
      serves: [EncryptionKeys],
      kms_id: "kms-1",
      token_path: undefined,
      certificate_path: "/a.pem",
      certificate_key_path: "/a.key",
    } as Types.ProviderRecord;
    serve(ovhFiles);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://kms.other" },
    });
    const certificatePath = await input("/a.pem");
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
    await saveAgain();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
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
      kind: OvhKms,
      serves: [EncryptionKeys],
      kms_id: "kms-1",
    } as Types.ProviderRecord;
    serve(ovh);
    renderProvider();
    expect(await screen.findByText("kms-1")).toBeInTheDocument();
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
        "UpdateProvider",
        expect.objectContaining({
          endpoint: "https://kms.other",
          credential: "new-token",
          certificate: "",
        }),
      ),
    );
  });

  it("hides the OVH KMS mTLS PEMs, which may carry the private key", async () => {
    serve({
      ...PROVIDER,
      kind: OvhKms,
      serves: [EncryptionKeys],
      kms_id: "kms-1",
    } as Types.ProviderRecord);
    renderProvider();
    for (const placeholder of [
      "-----BEGIN CERTIFICATE-----",
      "-----BEGIN PRIVATE KEY-----",
    ]) {
      const pem = await screen.findByPlaceholderText(placeholder);
      expect(pem.tagName).toBe("TEXTAREA");
      expect(pem).not.toHaveAttribute("data-revealed");
      expect(pem).toHaveAttribute("spellcheck", "false");
      expect(pem).toHaveAttribute("autocomplete", "off");
    }
  });

  it("lets a provider without a credential move freely", async () => {
    const bare = { ...PROVIDER, credential_set: false };
    serve(bare);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.other" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        endpoint: "https://vault.other",
      }),
    );
    expect(
      screen.queryByText("Enter the credential again"),
    ).not.toBeInTheDocument();
  });

  it("asks for the credential again for a new Keystone auth endpoint", async () => {
    const barbican = {
      ...PROVIDER,
      kind: Barbican,
      endpoint: "https://keymanager.test",
      auth_endpoint: "https://keystone.test",
      credential_id: "app-cred",
    } as Types.ProviderRecord;
    serve(barbican);
    renderProvider();
    fireEvent.change(await input("https://keystone.test"), {
      target: { value: "https://keystone.other" },
    });
    expect(
      await screen.findByText(/enter the Application Credential Secret again/),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: ENDPOINT_REENTRY_ERROR,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    fireEvent.change(
      screen.getByPlaceholderText("The Keystone application credential secret"),
      { target: { value: "new-secret" } },
    );
    await saveAgain();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        auth_endpoint: "https://keystone.other",
        credential: "new-secret",
        encryption_key: undefined,
      }),
    );
  });

  it("does not ask when the endpoint only gains whitespace", async () => {
    serve(PROVIDER);
    renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: `${ENDPOINT} ` },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        endpoint: `${ENDPOINT} `,
      }),
    );
    expect(
      screen.queryByText("Enter the credential again"),
    ).not.toBeInTheDocument();
  });
});

describe("ProviderPage git hosts", () => {
  it("asks for the token again for a new endpoint", async () => {
    serve(GIT);
    renderProvider();
    fireEvent.change(await input("https://github.test"), {
      target: { value: "https://git.other" },
    });
    expect(
      await screen.findByText(/enter the https token again below/),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: ENDPOINT_REENTRY_ERROR,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("clears the credential in the same request as the new endpoint", async () => {
    serve(GIT);
    renderProvider();
    fireEvent.change(await input("https://github.test"), {
      target: { value: "https://git.other" },
    });
    fireEvent.click(await toggle("Clear Credential"));
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    // One request: a failed endpoint change leaves the token stored.
    expect(mocks.write.mock.calls).toEqual([
      [
        "UpdateProvider",
        {
          id: "p1",
          endpoint: "https://git.other",
          clear_credential: true,
        },
      ],
    ]);
  });

  it("lets a provider for public repositories move freely", async () => {
    const bare = { ...GIT, credential_set: false, encryption_key: undefined };
    serve(bare);
    renderProvider();
    expect(
      await screen.findByText("None (public repositories)"),
    ).toBeInTheDocument();
    expect(screen.queryByText("Clear Credential")).not.toBeInTheDocument();
    fireEvent.change(await input("https://github.test"), {
      target: { value: "https://git.other" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        endpoint: "https://git.other",
      }),
    );
  });

  it("sends the poll interval on its own", async () => {
    serve(GIT);
    renderProvider();
    await input("https://github.test");
    fireEvent.change(
      screen.getByRole("textbox", { name: "Poll Interval (seconds)" }),
      { target: { value: "0" } },
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        poll_interval_secs: 0,
      }),
    );
  });
});

describe("ProviderPage Cicada providers", () => {
  it("asks for the credential again for an auth mode switch", async () => {
    serve(CICADA);
    renderProvider();
    // The details show the auth; the OVH KMS / Barbican rows and
    // inputs stay hidden.
    expect(await screen.findByText("API Key K_a_K")).toBeInTheDocument();
    expect(screen.queryByText("KMS ID")).not.toBeInTheDocument();
    expect(
      screen.queryByText("Keystone Auth Endpoint"),
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/mTLS Certificate/)).not.toBeInTheDocument();
    expect(screen.queryByText("Clear Credential")).not.toBeInTheDocument();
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
    await saveAgain();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        credential_id: "",
        credential: SIGNING_KEY,
        encryption_key: undefined,
      }),
    );
  });

  it("warns of a plain http endpoint, per auth mode", async () => {
    serve({ ...CICADA, credential_id: undefined } as Types.ProviderRecord);
    renderProvider();
    const endpoint = await input("https://cicada.test");
    // The details' Auth row (and the Auth select's value).
    expect(screen.getAllByText("Signing Key").length).toBeGreaterThan(0);
    // A remote Core always needs a credential: nothing to clear, and
    // never "None".
    expect(screen.queryByLabelText("Clear Credential")).toBeNull();
    expect(screen.queryByText("Clear Credential")).not.toBeInTheDocument();
    expect(
      screen.queryByText("None (public repositories)"),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("Unencrypted endpoint")).not.toBeInTheDocument();
    fireEvent.change(endpoint, { target: { value: "http://cicada.test" } });
    expect(
      await screen.findByText(
        /Plain http: the key material, secret values and file contents travel unencrypted/,
      ),
    ).toBeInTheDocument();
    // Signing key auth: nothing reusable travels.
    expect(screen.queryByText(/the API secret/)).not.toBeInTheDocument();
  });
});

describe("ProviderPage workload identity", () => {
  const PATH = "/var/run/secrets/tokens/cicada";
  /** A Cicada provider on a workload identity. */
  const IDENTITY = {
    ...CICADA,
    credential_id: undefined,
    credential_set: false,
    encryption_key: undefined,
    jwt_path: PATH,
  } as Types.ProviderRecord;

  /** The token file path input, once the user is in. */
  const pathInput = () => input(PATH);

  /** The remote Core's address input, once the user is in. */
  const addressInput = () => input("https://cicada.test");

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

  it("lets an admin change the token file path", async () => {
    serve(IDENTITY);
    renderProvider();
    fireEvent.change(await pathInput(), {
      target: { value: "/run/other-token" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        jwt_path: "/run/other-token",
      }),
    );
  });

  it("lets anyone else only clear it, with a credential", async () => {
    connector();
    serve(IDENTITY);
    renderProvider();
    const path = await pathInput();
    fireEvent.change(path, { target: { value: "/run/other-token" } });
    expect(await screen.findByText(HOST_PATH_ADMIN)).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: HOST_PATH_ADMIN,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();

    // Blanked: a credential has to come along.
    fireEvent.change(path, { target: { value: "" } });
    await saveAgain();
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
    // The identity stored no inline credential, and no key is picked:
    // the server seals the new one under the default key.
    await saveAgain();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        credential: SIGNING_KEY,
        encryption_key: undefined,
        jwt_path: "",
      }),
    );
  });

  it("switches off the identity with a credential alone", async () => {
    serve(IDENTITY);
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
    fireEvent.click(
      screen.getByRole("button", { name: "Select bootstrap key" }),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "UpdateProvider",
        expect.objectContaining({
          credential: SIGNING_KEY,
          encryption_key: "boot",
          jwt_path: "",
        }),
      ),
    );
  });

  it("asks for the token file path again for a new endpoint", async () => {
    serve(IDENTITY);
    renderProvider();
    fireEvent.change(await addressInput(), {
      target: { value: "https://cicada.other" },
    });
    expect(
      await screen.findByText(
        /never presents the stored workload identity token to a new endpoint/,
      ),
    ).toBeInTheDocument();
    fireEvent.click(
      await toggle("Send the Workload Identity Token File Path Again"),
    );
    await waitFor(() =>
      expect(
        screen.queryByText("Enter the credential again"),
      ).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        endpoint: "https://cicada.other",
        jwt_path: PATH,
      }),
    );
  });

  it("tells anyone else the identity file is an admin's to resend", async () => {
    connector();
    serve(IDENTITY);
    renderProvider();
    fireEvent.change(await addressInput(), {
      target: { value: "https://cicada.other" },
    });
    expect(
      await screen.findByText(
        /token file on the Core host is an admin's to point the provider at/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Send the Workload Identity Token File Path Again"),
    ).not.toBeInTheDocument();
  });

  it("keeps the identity input from anyone else on a provider without one", async () => {
    connector();
    serve(PROVIDER);
    renderProvider();
    await endpointInput();
    const path = screen.getByPlaceholderText("/var/run/secrets/tokens/cicada");
    expect(path).toBeDisabled();
    expect(
      screen.queryByRole("textbox", { name: "Role" }),
    ).not.toBeInTheDocument();
  });

  it("lets an admin switch a Vault provider to an identity, asking its role", async () => {
    serve(PROVIDER);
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
    await saveAgain();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        jwt_path: PATH,
        role: "cicada",
      }),
    );
  });
});

describe("ProviderPage Vault settings", () => {
  const KEY_VAULT = {
    ...PROVIDER,
    name: "vault-keys",
    namespace: "admin",
    kv_mount: "teams/a",
  } as Types.ProviderRecord;

  /** A config input by its label, once the user is in. */
  async function setting(label: string, enabled = true) {
    const input = await screen.findByRole("textbox", { name: label });
    if (enabled) await waitFor(() => expect(input).toBeEnabled());
    return input as HTMLInputElement;
  }

  it("shows the stored settings, empty when unset", async () => {
    serve(KEY_VAULT);
    renderProvider();
    expect(await setting("Vault Namespace")).toHaveValue("admin");
    expect(await setting("KV Mount")).toHaveValue("teams/a");
    expect(await setting("Auth Mount")).toHaveValue("");
  });

  it("sends a new mount, and an empty string to clear one", async () => {
    serve(KEY_VAULT);
    renderProvider();
    fireEvent.change(await setting("Auth Mount"), {
      target: { value: "auth/team-approle" },
    });
    fireEvent.change(await setting("Vault Namespace"), {
      target: { value: "" },
    });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        auth_mount: "auth/team-approle",
        namespace: "",
      }),
    );
  });

  it("refuses what Core refuses, in its words", async () => {
    serve(KEY_VAULT);
    renderProvider();
    fireEvent.change(await setting("Auth Mount"), {
      target: { value: "approle" },
    });
    const refusal =
      "Invalid Vault 'auth_mount': an auth method is mounted under 'auth/', eg. 'auth/approle'";
    expect(await screen.findByText(refusal)).toBeVisible();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith({
        message: refusal,
        color: "red",
      }),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("says that a new KV mount moves where the keys and mappings are read", async () => {
    serve(KEY_VAULT);
    renderProvider();
    await setting("KV Mount");
    expect(
      screen.getAllByText(/Keys and mappings are read under the new value/)
        .length,
    ).toBeGreaterThan(0);
  });

  it("shows none on another kind", async () => {
    serve({
      ...PROVIDER,
      kind: Barbican,
      endpoint: "https://keymanager.test",
      auth_endpoint: "https://keystone.test",
      credential_id: "app-cred",
    } as Types.ProviderRecord);
    renderProvider();
    await screen.findByDisplayValue("https://keystone.test");
    expect(
      screen.queryByRole("textbox", { name: "Vault Namespace" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("textbox", { name: "KV Mount" }),
    ).not.toBeInTheDocument();
  });

  it("takes custody while keys live on the provider", async () => {
    connector();
    serve(KEY_VAULT, [
      key({
        id: "k1",
        kind: Types.EncryptionKeyKind.External,
        provider: "p1",
      }),
    ]);
    renderProvider();
    for (const label of ["Vault Namespace", "KV Mount", "Auth Mount"]) {
      const input = await setting(label, false);
      await waitFor(() => expect(input).toBeDisabled());
    }
  });
});

describe("ProviderPage admin gate", () => {
  it("locks the connection, credential and bootstrap key of a provider the app key loads through", async () => {
    connector();
    serve(PROVIDER, [APP_ON_PROVIDER]);
    renderProvider();
    expect(
      await screen.findByText(
        /^The app key 'app-key' loads through this provider: only an admin.*Renaming, testing it and its cache \/ poll intervals stay open to provider:update\.$/,
      ),
    ).toBeInTheDocument();
    expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled();
    expect(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
    ).toBeDisabled();
    // The bootstrap key move is an admin's here too.
    expect(
      screen.getByRole("button", { name: "Select bootstrap key" }),
    ).toBeDisabled();
  });

  it("leaves the cache TTL to provider:update on a provider the app key loads through", async () => {
    connector();
    serve(PROVIDER, [APP_ON_PROVIDER]);
    renderProvider();
    await screen.findByText(
      /^The app key 'app-key' loads through this provider/,
    );
    const ttl = screen.getByRole("textbox", { name: "Cache TTL (seconds)" });
    await waitFor(() => expect(ttl).toBeEnabled());
    fireEvent.change(ttl, { target: { value: "30" } });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        cache_ttl_secs: 30,
      }),
    );
  });

  it("leaves it to an admin", async () => {
    serve(PROVIDER, [APP_ON_PROVIDER]);
    renderProvider();
    await endpointInput();
    expect(screen.queryByText("Admin only")).not.toBeInTheDocument();
    // The chain is not even walked.
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListProviders",
      expect.anything(),
    );
  });

  it("walks no chain for a provider serving no keys", async () => {
    connector();
    serve(GIT);
    renderProvider();
    await input("https://github.test");
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListProviders",
      expect.anything(),
    );
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListEncryptionKeys",
      expect.anything(),
    );
  });

  it("keeps a 403 the lists could not foresee in view", async () => {
    connector();
    serve(PROVIDER);
    const refusal =
      "Only an admin can update the connection or credential of a provider the app secrets load through ('holder' loads through it)";
    mocks.write.mockRejectedValue({ status: 403, result: { error: refusal } });
    renderProvider();
    fireEvent.change(
      await screen.findByPlaceholderText("Vault token (or AppRole secret id)"),
      { target: { value: "new-token" } },
    );
    await save();
    expect(await screen.findByText("Admin only")).toBeInTheDocument();
    expect(screen.getByText(refusal)).toBeInTheDocument();
    // The draft is dropped and the config locked.
    await waitFor(() =>
      expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled(),
    );
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});

describe("ProviderPage keys living on the provider", () => {
  /** An External key on PROVIDER (not the app key). */
  const ON_PROVIDER = key({
    id: "on",
    name: "on-provider",
    kind: Types.EncryptionKeyKind.External,
    provider: PROVIDER.id,
  });
  const LOCKED = /encryption_key:custody on every key living on this provider/;
  const credentialInput = () =>
    screen.getByPlaceholderText("Vault token (or AppRole secret id)");

  it("locks the connection and credential of a provider a key lives on", async () => {
    connector();
    serve(PROVIDER, [ON_PROVIDER]);
    renderProvider();
    expect((await screen.findAllByText(LOCKED)).length).toBeGreaterThan(0);
    expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled();
    expect(credentialInput()).toBeDisabled();
    // Only those fields: renaming, the cache TTL and the bootstrap
    // key move stay open, so the config itself is not locked.
    expect(screen.queryByText("Admin only")).not.toBeInTheDocument();
    expect(
      screen.getByRole("textbox", { name: "Cache TTL (seconds)" }),
    ).toBeEnabled();
    expect(
      screen.getByRole("button", { name: "Select bootstrap key" }),
    ).toBeEnabled();
  });

  it("counts an archived key living on it", async () => {
    connector();
    serve(PROVIDER, [], [{ ...ON_PROVIDER, archived: "2026-09-23T11:00:00Z" }]);
    renderProvider();
    expect((await screen.findAllByText(LOCKED)).length).toBeGreaterThan(0);
    expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled();
  });

  it("leaves a provider no key lives on open", async () => {
    connector();
    serve(
      PROVIDER,
      [key({ id: "elsewhere", provider: "p2" })],
      [{ ...ON_PROVIDER, provider: "p2", archived: "2026-09-23T11:00:00Z" }],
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

  it("leaves it to a custody holder of every key on it", async () => {
    member(["provider:read", "provider:update", "provider:connect"]);
    mocks.grants.push({
      capability: "encryption_key:custody",
      all: false,
      ids: [ON_PROVIDER.id],
    });
    serve(PROVIDER, [ON_PROVIDER]);
    renderProvider();
    await endpointInput();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(credentialInput()).toBeEnabled();
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });

  it("leaves it to an admin, who holds custody", async () => {
    serve(PROVIDER, [ON_PROVIDER]);
    renderProvider();
    await endpointInput();
    expect(credentialInput()).toBeEnabled();
    expect(screen.queryByText(LOCKED)).not.toBeInTheDocument();
  });
});

describe("ProviderPage capabilities", () => {
  const trash = () => document.querySelector("[class*='lucide-trash']");
  /** Renders the provider once the client's access is in. */
  async function renderMember() {
    renderProvider();
    await screen.findAllByText("provider-one", { exact: false });
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
  }

  /** `provider:update` covers the name and the cache, the connection
   * takes `provider:connect`. */
  it("edits the name and cache, not the connection, without provider:connect", async () => {
    member(["provider:read", "provider:update"]);
    serve(PROVIDER, []);
    await renderMember();
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    const ttl = screen.getByRole("textbox", { name: "Cache TTL (seconds)" });
    await waitFor(() => expect(ttl).toBeEnabled());
    expect(screen.getByDisplayValue(ENDPOINT)).toBeDisabled();
    expect(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
    ).toBeDisabled();
    expect(
      screen.getAllByText(/takes provider:connect\./).length,
    ).toBeGreaterThan(0);
    // The bootstrap key is the update's.
    expect(
      screen.getByRole("button", { name: "Select bootstrap key" }),
    ).toBeEnabled();
    expect(
      screen.getByRole("button", { name: "Test Provider" }),
    ).toBeInTheDocument();
    expect(trash()).toBeNull();

    fireEvent.change(ttl, { target: { value: "30" } });
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateProvider", {
        id: "p1",
        cache_ttl_secs: 30,
      }),
    );
  });

  it("edits the connection, not the cache, with provider:connect alone", async () => {
    member(["provider:read", "provider:connect"]);
    serve(PROVIDER, []);
    await renderMember();
    await endpointInput();
    expect(
      screen.getByRole("textbox", { name: "Cache TTL (seconds)" }),
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Select bootstrap key" }),
    ).toBeDisabled();
    expect(screen.queryByTitle("Rename")).toBeNull();
    // Testing is the update's.
    expect(screen.queryByRole("button", { name: "Test Provider" })).toBeNull();
  });

  it("offers the delete with provider:delete", async () => {
    member(["provider:read", "provider:delete"]);
    serve(PROVIDER, []);
    await renderMember();
    await waitFor(() => expect(trash()).not.toBeNull());
    expect(screen.queryByTitle("Rename")).toBeNull();
  });

  /** Anyone else reads the redacted record: no config, no credential
   * details. */
  it("shows no config without provider:read, update or connect", async () => {
    member(["provider:list"]);
    serve(PROVIDER, []);
    await renderMember();
    expect(screen.queryByText("Config")).toBeNull();
    expect(screen.queryByText("Encrypted on database")).toBeNull();
    expect(trash()).toBeNull();
  });
});

describe("ProviderPage switching providers", () => {
  it("starts the next provider from its own record", async () => {
    const other = {
      ...PROVIDER,
      id: "p2",
      name: "provider-two",
      endpoint: "https://vault.two",
    } as Types.ProviderRecord;
    mocks.read.mockImplementation(async (type, params) => {
      switch (type) {
        case "GetCoreInfo":
          return { title: "Cicada" };
        case "GetProvider":
          return (params as { id: string }).id === other.id ? other : PROVIDER;
        case "ListEncryptionKeys":
        case "ListArchivedEncryptionKeys":
        case "ListProviders":
          return [];
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
    const { navigate } = renderProvider();
    fireEvent.change(await endpointInput(), {
      target: { value: "https://vault.typed" },
    });
    fireEvent.change(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
      { target: { value: "typed-token" } },
    );

    // The omni search links straight to the other provider.
    await navigate("/providers/p2");
    await input("https://vault.two");
    expect(
      screen.getByPlaceholderText("Vault token (or AppRole secret id)"),
    ).toHaveValue("");
    expect(screen.queryByDisplayValue("typed-token")).not.toBeInTheDocument();
    expect(
      screen.queryByText("Enter the credential again"),
    ).not.toBeInTheDocument();
  });
});
