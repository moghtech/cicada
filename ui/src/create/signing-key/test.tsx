import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { signingKeys } from "mogh_auth_client";
import { PUBLIC_KEY_FINGERPRINT_DESCRIPTION } from "mogh_ui";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { CICADA_BASE_URL } from "@/lib/base-url";
import { BROWSER_KEY_PAIR_ERROR, ENROLLED_LABEL } from "@/lib/signing-key";
import CreateSigningKey from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  manage: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  generate: vi.fn<() => Promise<{ privateKey: string; publicKey: string }>>(),
}));

// mogh_ui's `useManageAuth` posts through the auth client.
vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
  MoghAuthClient: () => ({ manage: mocks.manage }),
  isReauthenticationRequired: () => false,
  // The real one (`beforeEach`), unless a test makes it fail.
  generateSigningKey: () => mocks.generate(),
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
      getUser: async () => ({ id: "user", admin: false }),
    }),
  };
});

// A throwaway Ed25519 pair (the example key of RFC 8410).
const PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const PUBLIC = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
// The fingerprint of its post-quantum (ML-DSA-65) key, as mogh_pki
// derives it: `<public key>.<fingerprint>` registers the key enrolled.
const FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";
// What a fingerprint recipe prints where the ML-DSA-65 step failed.
const FINGERPRINT_OF_NOTHING = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
// An X25519 public key, which Core refuses.
const X25519_PUBLIC =
  "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey("test-user", "create-signing-key-draft-v1");

beforeAll(installDomShims);
beforeEach(async () => {
  const actual =
    await vi.importActual<typeof import("mogh_auth_client")>(
      "mogh_auth_client",
    );
  mocks.generate.mockImplementation(actual.generateSigningKey);
});
afterEach(() => {
  vi.clearAllMocks();
});

async function openForm() {
  mocks.read.mockImplementation(async (type) => {
    if (type === "GetCoreInfo") {
      return { title: "Cicada" };
    }
    throw new Error(`unexpected read ${type}`);
  });
  renderApp(<CreateSigningKey />);
  fireEvent.click(screen.getByRole("button", { name: "Create Signing Key" }));
  fireEvent.change(await screen.findByLabelText(/^Name/), {
    target: { value: "terraform" },
  });
}

/** The form's submit button (the popover's target shares its name). */
const submit = () =>
  screen.getAllByRole("button", { name: "Create Signing Key" }).at(-1)!;

const publicKeyInput = () => screen.getByLabelText("Public key");

// Its name runs on with the description, which the label holds.
const ENROLLED_NAME = new RegExp(`^${ENROLLED_LABEL}`);
const enrolledSwitch = () =>
  screen.getByRole("switch", { name: ENROLLED_NAME });

describe("CreateSigningKey", () => {
  it("shows a generated private key once, with the snippet", async () => {
    mocks.manage.mockResolvedValue({ private_key: PRIVATE });
    await openForm();
    fireEvent.click(submit());

    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith("CreateSigningKey", {
        name: "terraform",
        expires: expect.any(Number),
        cidr_whitelist: [],
        public_key: "",
      }),
    );
    expect(await screen.findByLabelText("Private key")).toHaveValue(PRIVATE);
    expect(screen.getByText(/It cannot be retrieved again/)).toBeVisible();
    const snippet = screen.getByTestId("signing-key-snippet");
    expect(snippet).toHaveTextContent(`CICADA_ADDRESS="${CICADA_BASE_URL}"`);
    expect(snippet).toHaveTextContent(`CICADA_SIGNING_KEY="${PRIVATE}"`);

    // The Terraform block reads the key from a variable: the
    // private key itself never lands in Terraform files.
    fireEvent.click(screen.getByRole("radio", { name: "Terraform" }));
    const terraform = screen.getByTestId("signing-key-snippet");
    expect(terraform).toHaveTextContent("signing_key = var.cicada_signing_key");
    expect(terraform).not.toHaveTextContent(PRIVATE);
  });

  it("sends a pasted public key, and shows no private key", async () => {
    mocks.manage.mockResolvedValue({});
    await openForm();
    fireEvent.change(publicKeyInput(), { target: { value: ` ${PUBLIC}\n` } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());

    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith(
        "CreateSigningKey",
        expect.objectContaining({ public_key: PUBLIC }),
      ),
    );
    expect(
      await screen.findByText(/Core stored your public key/),
    ).toBeVisible();
    expect(screen.queryByLabelText("Private key")).not.toBeInTheDocument();
    expect(screen.getByTestId("signing-key-snippet")).toHaveTextContent(
      'CICADA_SIGNING_KEY="$(cat cicada.key)"',
    );
  });

  it("never sends a private key pasted as the public key", async () => {
    await openForm();
    fireEvent.change(publicKeyInput(), { target: { value: PRIVATE } });

    // Cicada's hint, naming its key file (mogh_ui's default names
    // another one).
    expect(
      await screen.findByText(
        /^This is a private key.*openssl pkey -in cicada\.key -pubout$/,
      ),
    ).toBeVisible();
    await waitFor(() => expect(submit()).toBeDisabled());
    fireEvent.submit(submit().closest("form")!);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(mocks.manage).not.toHaveBeenCalled();
  });

  it("tells a pasted X25519 public key that signing keys are Ed25519 keys", async () => {
    await openForm();
    // The hint offers a new pair.
    expect(screen.getByText(/Empty: a new pair is made/)).toBeVisible();
    fireEvent.change(publicKeyInput(), { target: { value: X25519_PUBLIC } });

    expect(
      await screen.findByText(
        /^This is an X25519 key: signing keys are Ed25519 keys/,
      ),
    ).toBeVisible();
    await waitFor(() => expect(submit()).toBeDisabled());
    fireEvent.submit(submit().closest("form")!);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(mocks.manage).not.toHaveBeenCalled();
  });
});

describe("CreateSigningKey post-quantum key", () => {
  it("sends a public key with the fingerprint of its post-quantum key", async () => {
    mocks.manage.mockResolvedValue({});
    await openForm();
    // How it comes with the public key, in mogh_ui's words.
    expect(
      screen.getByText(PUBLIC_KEY_FINGERPRINT_DESCRIPTION, { exact: false }),
    ).toBeVisible();
    fireEvent.change(publicKeyInput(), {
      target: { value: ` ${PUBLIC}.${FINGERPRINT}\n` },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());

    // Core registers the key enrolled.
    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith(
        "CreateSigningKey",
        expect.objectContaining({ public_key: `${PUBLIC}.${FINGERPRINT}` }),
      ),
    );
    expect(
      await screen.findByText(/Core stored your public key/),
    ).toBeVisible();
  });

  it("refuses a malformed fingerprint before sending, saying what it is", async () => {
    await openForm();
    fireEvent.change(publicKeyInput(), {
      target: { value: `${PUBLIC}.${FINGERPRINT.slice(1)}` },
    });
    expect(
      await screen.findByText(
        /fingerprint of its post-quantum key: 44 characters of base64/,
      ),
    ).toBeVisible();
    await waitFor(() => expect(submit()).toBeDisabled());

    // The SHA-256 of nothing, from a recipe whose ML-DSA-65 step failed.
    fireEvent.change(publicKeyInput(), {
      target: { value: `${PUBLIC}.${FINGERPRINT_OF_NOTHING}` },
    });
    expect(await screen.findByText(/SHA-256 of nothing/)).toBeVisible();
    await waitFor(() => expect(submit()).toBeDisabled());
    fireEvent.submit(submit().closest("form")!);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(mocks.manage).not.toHaveBeenCalled();
  });
});

describe("CreateSigningKey post-quantum enrolled", () => {
  it("is on by default: Core makes the pair, enrolled", async () => {
    mocks.manage.mockResolvedValue({ private_key: PRIVATE });
    await openForm();
    expect(enrolledSwitch()).toBeChecked();
    expect(screen.getByText(/Core makes the pair/)).toBeVisible();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());

    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith(
        "CreateSigningKey",
        expect.objectContaining({ public_key: "" }),
      ),
    );
    expect(mocks.generate).not.toHaveBeenCalled();
    expect(await screen.findByLabelText("Private key")).toHaveValue(PRIVATE);
  });

  it("off: the browser makes the pair, Core gets its public key alone, and the private key is shown once", async () => {
    mocks.manage.mockResolvedValue({});
    await openForm();
    fireEvent.click(enrolledSwitch());
    expect(enrolledSwitch()).not.toBeChecked();
    expect(screen.getByText(/Your browser makes the pair/)).toBeVisible();
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());

    await waitFor(() => expect(mocks.manage).toHaveBeenCalledTimes(1));
    const [variant, params] = mocks.manage.mock.calls[0] as [
      string,
      { public_key: string },
    ];
    expect(variant).toBe("CreateSigningKey");
    // Base64 spki der of an Ed25519 key, without `.<fingerprint>`.
    expect(params.public_key).toMatch(/^MCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=$/);
    // The private key shown is the browser's, of the public key sent.
    const shown = (await screen.findByLabelText(
      "Private key",
    )) as HTMLTextAreaElement;
    expect((await signingKeys(shown.value)).publicKey).toBe(params.public_key);
    expect(screen.getByText(/It cannot be retrieved again/)).toBeVisible();
    expect(screen.getByTestId("signing-key-snippet")).toHaveTextContent(
      `CICADA_SIGNING_KEY="${shown.value}"`,
    );
  });

  it("is only there for a new pair: a given public key decides itself", async () => {
    mocks.manage.mockResolvedValue({});
    await openForm();
    fireEvent.click(enrolledSwitch());
    fireEvent.change(publicKeyInput(), { target: { value: PUBLIC } });
    await waitFor(() =>
      expect(
        screen.queryByRole("switch", { name: ENROLLED_NAME }),
      ).not.toBeInTheDocument(),
    );
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith(
        "CreateSigningKey",
        expect.objectContaining({ public_key: PUBLIC }),
      ),
    );
    expect(mocks.generate).not.toHaveBeenCalled();
  });

  it("says what to do where the browser can't make the pair, and sends nothing", async () => {
    mocks.generate.mockRejectedValue(
      new DOMException("Unrecognized algorithm name", "NotSupportedError"),
    );
    await openForm();
    fireEvent.click(enrolledSwitch());
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());

    expect(await screen.findByText(BROWSER_KEY_PAIR_ERROR)).toBeVisible();
    expect(mocks.manage).not.toHaveBeenCalled();
    // Turned on again: Core makes it.
    mocks.manage.mockResolvedValue({ private_key: PRIVATE });
    fireEvent.click(enrolledSwitch());
    await waitFor(() =>
      expect(
        screen.queryByText(BROWSER_KEY_PAIR_ERROR),
      ).not.toBeInTheDocument(),
    );
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.manage).toHaveBeenCalledWith(
        "CreateSigningKey",
        expect.objectContaining({ public_key: "" }),
      ),
    );
  });

  it("stays off in the draft", async () => {
    await openForm();
    fireEvent.click(enrolledSwitch());
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!).enrolled).toBe(false),
    );
    const open = () =>
      screen.getAllByRole("button", { name: "Create Signing Key" })[0];
    fireEvent.click(open());
    fireEvent.click(open());
    expect(await screen.findByLabelText(/^Name/)).toHaveValue("terraform");
    expect(enrolledSwitch()).not.toBeChecked();
  });
});

describe("CreateSigningKey private key", () => {
  it("is shown from the form's state only: the mutation lets go of it", async () => {
    mocks.read.mockResolvedValue({ title: "Cicada" });
    mocks.manage.mockResolvedValue({ private_key: PRIVATE });
    let client: QueryClient | undefined;
    function Probe() {
      client = useQueryClient();
      return null;
    }
    renderApp(
      <>
        <Probe />
        <CreateSigningKey />
      </>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Create Signing Key" }));
    fireEvent.change(await screen.findByLabelText(/^Name/), {
      target: { value: "terraform" },
    });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    expect(await screen.findByLabelText("Private key")).toHaveValue(PRIVATE);
    await waitFor(() =>
      expect(client!.getMutationCache().getAll()).toHaveLength(0),
    );
    // Still shown.
    expect(screen.getByLabelText("Private key")).toHaveValue(PRIVATE);
  });
});

describe("CreateSigningKey draft", () => {
  it("keeps the form across a close, with a public key once it is one, never a private key", async () => {
    mocks.manage.mockResolvedValue({});
    await openForm();
    const spy = vi.spyOn(Storage.prototype, "setItem");
    try {
      fireEvent.change(publicKeyInput(), { target: { value: PRIVATE } });
      await waitFor(() =>
        expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!)).toEqual({
          name: "terraform",
          expires: "90 days",
          cidr_whitelist: [],
          public_key: "",
          enrolled: true,
        }),
      );
      for (const [, value] of spy.mock.calls) {
        expect(String(value)).not.toContain(PRIVATE.slice(0, 16));
      }
    } finally {
      spy.mockRestore();
    }
    fireEvent.change(publicKeyInput(), { target: { value: PUBLIC } });
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!).public_key).toBe(
        PUBLIC,
      ),
    );

    // Closed (the dropdown unmounts, as the login prompt's page away
    // does) and reopened.
    const open = () =>
      screen.getAllByRole("button", { name: "Create Signing Key" })[0];
    fireEvent.click(open());
    fireEvent.click(open());
    expect(await screen.findByLabelText(/^Name/)).toHaveValue("terraform");
    expect(publicKeyInput()).toHaveValue(PUBLIC);
    expect(screen.getByText("New Signing Key")).toBeInTheDocument();

    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    expect(
      await screen.findByText(/Core stored your public key/),
    ).toBeVisible();
    // Created: the draft is done with.
    expect(localStorage.getItem(DRAFT_KEY)).toBeNull();
  });

  it("clears the draft on its button", async () => {
    await openForm();
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).not.toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Clear draft" }));
    expect(screen.getByLabelText(/^Name/)).toHaveValue("");
    expect(localStorage.getItem(DRAFT_KEY)).toBeNull();
  });
});
