import { installDomShims, renderApp } from "@/test/render";
import { draftStorageKey } from "@/lib/drafts";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { setOnReauthenticationRequired } from "mogh_ui";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import CreateOnboardingKey from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  /** The signed in user's admin flag: off for a member holding
   * onboarding_key:create on the ops group alone. */
  admin: true,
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
      getUser: async () => ({ id: "me", admin: mocks.admin }),
    }),
  };
});

// The example Ed25519 key of RFC 8410, base64 PKCS#8 (what
// `openssl genpkey -algorithm ed25519` holds inside its PEM).
const PKCS8 =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

/** The persisted create-form draft (the signed in test user's). */
const DRAFT_KEY = draftStorageKey(
  "test-user",
  "create-onboarding-key-draft-v1",
);

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
});

/** The rules of the issuers in force, as `ListTrustedIssuerRules`
 * lists them for admins. */
const RULES = [
  {
    issuer_id: "k8s",
    issuer_name: "Kubernetes",
    issuer_enabled: true,
    rule_id: "periphery",
    rule_name: "Periphery pods",
    rule_enabled: true,
  },
  {
    issuer_id: "k8s",
    issuer_name: "Kubernetes",
    issuer_enabled: true,
    rule_id: "workers",
    rule_name: "Workers",
    rule_enabled: true,
    bound: true,
    onboarding_key_id: "ok9",
    onboarding_key_name: "worker-pods",
  },
  {
    issuer_id: "k8s",
    issuer_name: "Kubernetes",
    issuer_enabled: true,
    rule_id: "builders",
    rule_name: "Builders",
    rule_enabled: true,
    // Bound to a key out of the client's sight: no id, no name.
    bound: true,
  },
];
async function openForm() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListGroups":
        return [];
      case "ListTrustedIssuerRules":
        return RULES;
      case "GetMyAccess":
        return {
          admin: false,
          grants: [
            {
              capability: "onboarding_key:create",
              all: false,
              ids: ["ops"],
              all_kinds: [],
            },
          ],
        };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockResolvedValue({ private_key: "", created: {} });
  renderApp(<CreateOnboardingKey />);
  fireEvent.click(
    screen.getByRole("button", { name: "Create Onboarding Key" }),
  );
  fireEvent.change(await screen.findByLabelText("Name"), {
    target: { value: "fleet" },
  });
}

/** The form's submit button (the popover's target shares its name). */
const submit = () =>
  screen.getAllByRole("button", { name: "Create Onboarding Key" }).at(-1)!;

const privateKeyInput = () =>
  screen.getByLabelText(/^Pre-existing Key/) as HTMLInputElement;

/** A select's visible input by its label (its hidden input shares
 * the label). */
const selectInput = (label: string) =>
  screen
    .getAllByLabelText(label)
    .find((input) => input.getAttribute("type") !== "hidden")!;

describe("CreateOnboardingKey pre-existing key", () => {
  it.each([
    ["a base64 PKCS#8 Ed25519 key", PKCS8, PKCS8],
    // The single line field drops the line breaks Core's PEM reader
    // needs: the body goes instead.
    [
      "a PEM Ed25519 key",
      `-----BEGIN PRIVATE KEY-----\n${PKCS8}\n-----END PRIVATE KEY-----`,
      PKCS8,
    ],
    [
      "a raw key of exactly 32 bytes",
      "O_abcdefghijklmnopqrstuvwxyz12_O",
      "O_abcdefghijklmnopqrstuvwxyz12_O",
    ],
  ])("sends %s", async (_, key, sent) => {
    await openForm();
    fireEvent.change(privateKeyInput(), { target: { value: key } });
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateOnboardingKey",
        expect.objectContaining({ name: "fleet", private_key: sent }),
      ),
    );
  });

  it.each([
    ["a longer value which is no key", "this is not a private key at all, no"],
    [
      "a public key",
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
    ],
    [
      "an X25519 key",
      "MC4CAQAwBQYDK2VuBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
    ],
    // Zero padded into the seed by Core before, a phrase anyone can
    // guess: Core takes exactly 32 raw bytes now.
    ["a raw key shorter than 32 bytes", "fleet-onboarding-key"],
    // 32 bytes, but the path of a key file, which Core never reads.
    ["a key file's path", "/run/secrets/cicada-onboard.priv"],
  ])("refuses %s", async (_, key) => {
    await openForm();
    fireEvent.change(privateKeyInput(), { target: { value: key } });
    await waitFor(() => expect(submit()).toBeDisabled());
  });

  it.each([
    ["a raw key shorter than 32 bytes", "prod"],
    ["a key file's path", "file:/etc/cicada/onboarding-0001"],
  ])("refuses %s with Core's words", async (_, key) => {
    await openForm();
    fireEvent.change(privateKeyInput(), { target: { value: key } });
    fireEvent.submit(submit().closest("form")!);
    expect(
      await screen.findByText(
        "Invalid onboarding private key: give an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes, or leave it empty to have one generated",
      ),
    ).toBeVisible();
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("describes the forms Core takes", async () => {
    await openForm();
    expect(screen.getByText(/PKCS#8 PEM or base64 DER/)).toBeVisible();
  });

  it("hides the typed key", async () => {
    await openForm();
    expect(privateKeyInput()).toHaveAttribute("type", "password");
  });
});

describe("CreateOnboardingKey expiry", () => {
  it("keeps the expiry when its selected option is picked again", async () => {
    // A blanked expiry would have meant `Never` (0): an onboarding
    // key minting devices for good.
    await openForm();
    fireEvent.click(selectInput("Expires"));
    fireEvent.click(await screen.findByRole("option", { name: "1 day" }));
    expect(selectInput("Expires")).toHaveValue("1 day");
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.write).toHaveBeenCalled());
    const [, params] = mocks.write.mock.calls[0] as [
      string,
      { expires: number },
    ];
    expect(params.expires).toBeGreaterThan(Date.now() + 23 * 3600 * 1000);
  });
});

describe("CreateOnboardingKey name", () => {
  it("refuses a name Core would refuse once trimmed", async () => {
    await openForm();
    const name = screen.getByLabelText("Name");
    fireEvent.change(name, { target: { value: "   " } });
    fireEvent.submit(submit().closest("form")!);
    expect(await screen.findByText("Name cannot be empty")).toBeVisible();

    fireEvent.change(name, { target: { value: "é".repeat(128) } });
    fireEvent.submit(submit().closest("form")!);
    expect(
      await screen.findByText("Name is 256 bytes long, at most 255 allowed"),
    ).toBeVisible();
    expect(mocks.write).not.toHaveBeenCalled();

    fireEvent.change(name, { target: { value: " fleet " } });
    fireEvent.submit(submit().closest("form")!);
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateOnboardingKey",
        expect.objectContaining({ name: " fleet " }),
      ),
    );
  });
});

describe("CreateOnboardingKey from a session logged in too long ago", () => {
  it("takes the user to log in again", async () => {
    // Core gates a new onboarding key (lasting access) behind a recent
    // login for a session (D16).
    const loginAgain = vi.fn();
    setOnReauthenticationRequired(loginAgain);
    await openForm();
    mocks.write.mockRejectedValue({
      status: 403,
      result: {
        error:
          "Reauthentication required: log in again to continue, this needs a login within the last 15 minutes",
        trace: [],
      },
    });
    fireEvent.click(submit());
    await waitFor(() => expect(loginAgain).toHaveBeenCalledTimes(1));
    expect(notifications.show).toHaveBeenCalledWith(
      expect.objectContaining({ title: "Log in again to continue" }),
    );
    expect(notifications.show).not.toHaveBeenCalledWith(
      expect.objectContaining({
        title: "Write request CreateOnboardingKey failed",
      }),
    );
    // Nothing was created: the form stays as it was.
    expect(screen.getByLabelText("Name")).toHaveValue("fleet");
  });
});

describe("CreateOnboardingKey draft", () => {
  it("keeps the form across a close (the login prompt's page away), never the pre-existing key", async () => {
    await openForm();
    const spy = vi.spyOn(Storage.prototype, "setItem");
    try {
      fireEvent.change(privateKeyInput(), { target: { value: PKCS8 } });
      await waitFor(() =>
        expect(JSON.parse(localStorage.getItem(DRAFT_KEY)!)).toEqual({
          name: "fleet",
          expires: "1 day",
          device_key_max_age_secs: "0",
          device_delete_after_disconnect_secs: "0",
          groups: [],
          cidr_whitelist: [],
          credential: "key",
          issuer_id: "",
          rule_id: "",
          private_key: "",
        }),
      );
      for (const [, value] of spy.mock.calls) {
        expect(String(value)).not.toContain(PKCS8.slice(0, 16));
      }
    } finally {
      spy.mockRestore();
    }

    // Closed (the dropdown unmounts) and reopened: the key is typed
    // again.
    const open = () =>
      screen.getAllByRole("button", { name: "Create Onboarding Key" })[0];
    fireEvent.click(open());
    fireEvent.click(open());
    expect(await screen.findByLabelText("Name")).toHaveValue("fleet");
    expect(privateKeyInput()).toHaveValue("");
    expect(screen.getByText("New Onboarding Key")).toBeInTheDocument();

    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateOnboardingKey",
        expect.objectContaining({ name: "fleet", private_key: "" }),
      ),
    );
    // Created: the draft is done with.
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).toBeNull());
  });

  it("clears the draft on its button", async () => {
    await openForm();
    await waitFor(() => expect(localStorage.getItem(DRAFT_KEY)).not.toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Clear draft" }));
    expect(screen.getByLabelText("Name")).toHaveValue("");
    expect(localStorage.getItem(DRAFT_KEY)).toBeNull();
  });
});

describe("CreateOnboardingKey bound to a trusted issuer rule", () => {
  /** A draft of the bound kind, as the form persists one. */
  const boundDraft = (over: Record<string, unknown>) =>
    JSON.stringify({
      name: "pods",
      expires: "Never",
      device_key_max_age_secs: "0",
      device_delete_after_disconnect_secs: "600",
      groups: [],
      cidr_whitelist: [],
      credential: "issuer",
      issuer_id: "k8s",
      rule_id: "periphery",
      private_key: "",
      ...over,
    });
  afterEach(() => localStorage.removeItem(DRAFT_KEY));

  it("sends the issuer and rule ids, and no key", async () => {
    localStorage.setItem(DRAFT_KEY, boundDraft({}));
    await openForm();
    // The rule selects in place of the key pair's input, showing the
    // draft's pick by name.
    await waitFor(() =>
      expect(selectInput("Trusted issuer")).toHaveValue("Kubernetes (k8s)"),
    );
    expect(selectInput("Rule")).toHaveValue("Periphery pods (periphery)");
    expect(
      screen.queryByLabelText(/^Pre-existing Key/),
    ).not.toBeInTheDocument();
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateOnboardingKey",
        expect.objectContaining({
          name: "fleet",
          issuer_id: "k8s",
          rule_id: "periphery",
          device_delete_after_disconnect_secs: 600,
          enabled: true,
        }),
      ),
    );
    const [, body] = mocks.write.mock.calls[0] as [
      string,
      { private_key?: string },
    ];
    expect(body.private_key).toBeUndefined();
    // No key to reveal: the form just closes.
    await waitFor(() =>
      expect(screen.queryByLabelText("Name")).not.toBeInTheDocument(),
    );
  });

  it("needs a rule", async () => {
    localStorage.setItem(DRAFT_KEY, boundDraft({ rule_id: "" }));
    await openForm();
    fireEvent.submit(submit().closest("form")!);
    expect(await screen.findByText("Pick a rule")).toBeVisible();
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("offers no rule another key is bound to", async () => {
    localStorage.setItem(DRAFT_KEY, boundDraft({ rule_id: "" }));
    await openForm();
    await waitFor(() => expect(selectInput("Rule")).toBeEnabled());
    fireEvent.click(selectInput("Rule"));
    const taken = await screen.findByRole("option", {
      name: /Workers \(workers\) · bound to worker-pods/,
    });
    expect(taken).toHaveAttribute("aria-disabled", "true");
    // A new key is none of the bound ones, those out of sight too.
    expect(
      screen.getByRole("option", { name: "Builders (builders) · bound" }),
    ).toHaveAttribute("aria-disabled", "true");
    expect(
      screen.getByRole("option", { name: "Periphery pods (periphery)" }),
    ).not.toHaveAttribute("aria-disabled", "true");
  });
});

describe("CreateOnboardingKey groups", () => {
  /** Core reaches a key of no group with onboarding_key:create on
   * every group alone. */
  it("takes a group from a manager of some groups", async () => {
    mocks.admin = false;
    await openForm();
    expect(
      await screen.findByText("Pick at least one of your managed groups."),
    ).toBeInTheDocument();
    expect(submit()).toBeDisabled();
    fireEvent.click(await screen.findByRole("combobox", { name: "Groups" }));
    fireEvent.click(await screen.findByRole("option", { name: "ops" }));
    await waitFor(() => expect(submit()).toBeEnabled());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith(
        "CreateOnboardingKey",
        expect.objectContaining({ name: "fleet", groups: ["ops"] }),
      ),
    );
  });

  it("asks no group of an admin", async () => {
    await openForm();
    await waitFor(() => expect(submit()).toBeEnabled());
    expect(screen.queryByText(/Pick at least one group/)).toBeNull();
  });
});
