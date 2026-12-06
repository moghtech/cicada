import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import OnboardingKeyPage from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: true,
  /** The client's grants (GetMyAccess), for a member. */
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
      getUser: async () => ({ id: "admin", admin: mocks.admin }),
    }),
  };
});
// The logs below the config have their own reads and no part in
// these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));

const PUBLIC = "MCowBQYDK2VwAyEAkm0q3lbBqVgNn6mRzQAQ0UQZdUXBi9wOyKCSi6ijt5s=";
/** Another key pair's. */
const OTHER_PUBLIC =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
/** The fingerprint of its post-quantum key. */
const OTHER_FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";

const onboardingKey = (
  over: Partial<Types.OnboardingKeyRecord>,
): Types.OnboardingKeyRecord => ({
  id: "ok1",
  name: "key-one",
  public_key: PUBLIC,
  enabled: true,
  groups: [],
  cidr_whitelist: [],
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
  ...over,
});

/** Core's reads over `keys`, by id. */
function serve(keys: Types.OnboardingKeyRecord[]) {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "GetOnboardingKey":
        return keys.find((key) => key.id === (params as { id: string }).id);
      case "GetMyAccess":
        return { admin: false, grants: mocks.grants };
      case "ListGroups":
        return [];
      case "ListTrustedIssuerRules":
        return [
          {
            issuer_id: "k8s",
            issuer_name: "Kubernetes",
            issuer_enabled: true,
            rule_id: "periphery",
            rule_name: "Periphery pods",
            rule_enabled: true,
            bound: true,
            onboarding_key_id: "ok3",
            onboarding_key_name: "pods",
          },
          {
            issuer_id: "k8s",
            issuer_name: "Kubernetes",
            issuer_enabled: true,
            rule_id: "workers",
            rule_name: "Workers",
            rule_enabled: false,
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
          {
            issuer_id: "gh",
            issuer_name: "GitHub",
            issuer_enabled: true,
            rule_id: "deploy",
            rule_name: "Deploy",
            rule_enabled: true,
          },
        ];
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** A select's visible input by its label (its hidden input shares
 * the label). */
const selectInput = (label: string) =>
  screen
    .getAllByLabelText(label)
    .find((input) => input.getAttribute("type") !== "hidden")!;

/** Types a group into the groups input (which takes input only
 * while focused) and adds it. */
function addGroup(group: string) {
  const input = screen.getByPlaceholderText("Select or create groups");
  input.focus();
  fireEvent.change(input, { target: { value: group } });
  fireEvent.keyDown(input, { key: "Enter" });
}

/** The Config's Save buttons (its layout holds one per screen
 * width): there are none without an unsaved change. */
const saveButtons = () => screen.queryAllByRole("button", { name: "Save" });

/** Saves the Config: its Save, then the one of the dialog listing
 * the changes. */
async function save() {
  fireEvent.click(saveButtons()[0]);
  const dialog = await screen.findByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
}

/** What the browser keeps of the page: its drafts. */
const stored = () =>
  Object.keys(localStorage)
    .map((key) => localStorage.getItem(key))
    .join("\n");

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
  mocks.grants = [];
});

describe("OnboardingKeyPage switching keys", () => {
  it("starts the next key from its own record", async () => {
    serve([onboardingKey({}), onboardingKey({ id: "ok2", name: "key-two" })]);
    const { navigate } = renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok1",
    });
    await screen.findByText("key-one");
    addGroup("ops");
    await waitFor(() => expect(saveButtons()).not.toHaveLength(0));

    // The other key holds the same (no) groups: nothing on the page
    // tells the records apart but the id.
    await navigate("/onboarding-keys/ok2");
    await screen.findByText("key-two");
    expect(saveButtons()).toHaveLength(0);
    expect(screen.queryByText("ops")).not.toBeInTheDocument();

    // The first key's draft waits for it.
    await navigate("/onboarding-keys/ok1");
    await screen.findByText("key-one");
    expect(await screen.findByText("ops")).toBeInTheDocument();
    expect(saveButtons()).not.toHaveLength(0);
  });
});

describe("OnboardingKeyPage groups", () => {
  it("keeps a group name holding a comma whole", async () => {
    // An LDAP-style group, as OIDC group mapping hands them out.
    serve([onboardingKey({ groups: ["cn=ops,ou=groups", "devs"] })]);
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok1",
    });
    expect(await screen.findByText("cn=ops,ou=groups")).toBeInTheDocument();
    expect(screen.getByText("devs")).toBeInTheDocument();
    expect(screen.queryByText("cn=ops")).not.toBeInTheDocument();
    expect(saveButtons()).toHaveLength(0);
  });

  it("saves the groups as the list they are", async () => {
    serve([onboardingKey({ groups: ["cn=ops,ou=groups"] })]);
    mocks.write.mockResolvedValue(onboardingKey({}));
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok1",
    });
    await screen.findByText("cn=ops,ou=groups");
    addGroup("devs");
    await waitFor(() => expect(saveButtons()).not.toHaveLength(0));
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateOnboardingKey", {
        id: "ok1",
        groups: ["cn=ops,ou=groups", "devs"],
      }),
    );
  });
});

describe("OnboardingKeyPage bound to a trusted issuer rule", () => {
  const bound = onboardingKey({
    id: "ok3",
    name: "pods",
    public_key: "",
    issuer_id: "k8s",
    rule_id: "periphery",
    device_delete_after_disconnect_secs: 900,
  });

  it("edits the issuer and rule instead of a public key", async () => {
    serve([bound]);
    mocks.write.mockResolvedValue(bound);
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok3",
    });
    await screen.findAllByLabelText("Trusted issuer");
    await waitFor(() =>
      expect(selectInput("Trusted issuer")).toHaveValue("Kubernetes (k8s)"),
    );
    expect(selectInput("Rule")).toHaveValue("Periphery pods (periphery)");
    expect(screen.queryByLabelText("Public key")).not.toBeInTheDocument();
    expect(saveButtons()).toHaveLength(0);
    // Another issuer: its rule is still to pick.
    fireEvent.click(selectInput("Trusted issuer"));
    fireEvent.click(await screen.findByRole("option", { name: "GitHub (gh)" }));
    expect(await screen.findByText("Pick a rule")).toBeInTheDocument();
    fireEvent.click(selectInput("Rule"));
    fireEvent.click(
      await screen.findByRole("option", { name: "Deploy (deploy)" }),
    );
    await waitFor(() =>
      expect(screen.queryByText("Pick a rule")).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateOnboardingKey", {
        id: "ok3",
        issuer_id: "gh",
        rule_id: "deploy",
      }),
    );
  });

  /** Another issuer starts without a rule: the save waits for it. */
  it("keeps an issuer without its rule unsaved", async () => {
    serve([bound]);
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok3",
    });
    await screen.findAllByLabelText("Trusted issuer");
    fireEvent.click(selectInput("Trusted issuer"));
    fireEvent.click(await screen.findByRole("option", { name: "GitHub (gh)" }));
    await screen.findByText("Pick a rule");
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: "Pick a rule", color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("shows the rule view only without onboarding_key:update", async () => {
    mocks.admin = false;
    mocks.grants = [
      { capability: "onboarding_key:read", all: false, ids: ["ops"] },
    ];
    serve([{ ...bound, groups: ["ops"] }]);
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok3",
    });
    await screen.findAllByLabelText("Trusted issuer");
    await waitFor(() =>
      expect(selectInput("Trusted issuer")).toHaveValue("Kubernetes (k8s)"),
    );
    expect(selectInput("Trusted issuer")).toBeDisabled();
    expect(selectInput("Rule")).toHaveValue("Periphery pods (periphery)");
    expect(selectInput("Rule")).toBeDisabled();
  });

  it("marks a disabled rule, and its own binding as free", async () => {
    serve([bound]);
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok3",
    });
    await screen.findAllByLabelText("Rule");
    fireEvent.click(selectInput("Rule"));
    expect(
      await screen.findByRole("option", {
        name: "Workers (workers) · disabled",
      }),
    ).toBeInTheDocument();
    // Bound to this very key: not "taken".
    expect(
      screen.getByRole("option", { name: "Periphery pods (periphery)" }),
    ).not.toHaveAttribute("aria-disabled", "true");
  });

  it("marks a rule bound to a key out of sight as taken", async () => {
    serve([bound]);
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok3",
    });
    await screen.findAllByLabelText("Rule");
    fireEvent.click(selectInput("Rule"));
    expect(
      await screen.findByRole("option", {
        name: "Builders (builders) · bound",
      }),
    ).toHaveAttribute("aria-disabled", "true");
  });
});

describe("OnboardingKeyPage capabilities", () => {
  /** A member managing the onboarding keys of `ops`. */
  function asOpsManager() {
    mocks.admin = false;
    mocks.grants = ["onboarding_key:read", "onboarding_key:update"].map(
      (capability) => ({
        capability,
        all: false,
        ids: ["ops", "dev"],
        all_kinds: [],
      }),
    );
  }
  const renderPage = () =>
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok1",
    });

  it("edits a key within the managed groups, picking among them", async () => {
    asOpsManager();
    serve([onboardingKey({ groups: ["ops"] })]);
    renderPage();
    const groups = await screen.findByPlaceholderText("Select groups");
    expect(await screen.findByTitle("Rename")).toBeInTheDocument();
    fireEvent.click(groups);
    // The managed groups not picked yet (ops is).
    expect(
      (await screen.findAllByRole("option")).map((o) => o.textContent),
    ).toEqual(["dev"]);
    fireEvent.click(screen.getByRole("option", { name: "dev" }));
    await waitFor(() => expect(saveButtons()).not.toHaveLength(0));
    // Deleting takes onboarding_key:delete.
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
  });

  /** Core reaches a key of no group with onboarding_key:update on
   * every group alone: the save keeps a group. */
  it("keeps a group on a key it saves", async () => {
    asOpsManager();
    serve([onboardingKey({ groups: ["ops"] })]);
    renderPage();
    const groups = await screen.findByPlaceholderText("Select groups");
    await screen.findByTitle("Rename");
    // Backspace in the empty input takes the last group off.
    groups.focus();
    fireEvent.keyDown(groups, { key: "Backspace" });
    const rule = "Pick at least one of your managed groups.";
    expect(await screen.findByText(rule)).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: rule, color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  /** A key of no group takes the capability on every group: managing
   * some groups does not reach it. */
  it("is view only on a key of no group", async () => {
    asOpsManager();
    serve([onboardingKey({ groups: [] })]);
    renderPage();
    const groups = await screen.findByPlaceholderText("Select groups");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(groups).toBeDisabled();
  });

  it("is view only on a key with a group outside them", async () => {
    asOpsManager();
    serve([onboardingKey({ groups: ["ops", "prod"] })]);
    renderPage();
    await screen.findAllByText("prod");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(screen.getByRole("switch")).toBeDisabled();
    expect(screen.getByPlaceholderText("Select groups")).toBeDisabled();
    // The read does not reach the key either: its public key is
    // Core's to clear, and the page says so.
    expect(
      screen.getByText("Seeing the public key takes onboarding_key:read."),
    ).toBeInTheDocument();
  });
});

describe("OnboardingKeyPage key tier", () => {
  /** The public key is the record's read: Core clears it without
   * onboarding_key:read on the key, so the page says so instead of
   * an empty key. A key bound to a rule still shows its rule. */
  function asOpsUpdater() {
    mocks.admin = false;
    mocks.grants = [
      { capability: "onboarding_key:update", all: false, ids: ["ops"] },
    ];
  }
  const renderPage = () =>
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok1",
    });

  it("hides the public key without onboarding_key:read", async () => {
    asOpsUpdater();
    serve([onboardingKey({ groups: ["ops"], public_key: "" })]);
    renderPage();
    expect(
      await screen.findByText(
        "Seeing the public key takes onboarding_key:read.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText("Public key")).not.toBeInTheDocument();
  });

  it("still shows a bound key's rule without the read", async () => {
    asOpsUpdater();
    serve([
      onboardingKey({
        groups: ["ops"],
        public_key: "",
        issuer_id: "k8s",
        rule_id: "periphery",
      }),
    ]);
    renderPage();
    // An updater edits the rule: its inputs carry the saved values.
    expect(await screen.findByDisplayValue("periphery")).toBeInTheDocument();
    expect(
      screen.queryByText("Seeing the public key takes onboarding_key:read."),
    ).not.toBeInTheDocument();
  });
});

describe("OnboardingKeyPage config", () => {
  const renderPage = () =>
    renderApp(<OnboardingKeyPage />, {
      path: "/onboarding-keys/:onboardingKey",
      at: "/onboarding-keys/ok1",
    });

  it("saves the changes together", async () => {
    serve([onboardingKey({})]);
    mocks.write.mockResolvedValue(onboardingKey({}));
    renderPage();
    fireEvent.click(await screen.findByRole("switch"));
    // A pasted PEM, whose line breaks the field drops.
    fireEvent.change(screen.getByLabelText("Public key"), {
      target: {
        value: `-----BEGIN PUBLIC KEY----- ${OTHER_PUBLIC} -----END PUBLIC KEY-----`,
      },
    });
    await save();
    // As Core stores the key: the PEM's body.
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateOnboardingKey", {
        id: "ok1",
        enabled: false,
        public_key: OTHER_PUBLIC,
      }),
    );
  });

  /** The private key of the pair is what devices onboard with: one
   * pasted in the public key's place is refused, and stays out of
   * the draft the browser keeps. */
  it("keeps a pasted private key out of the draft", async () => {
    serve([onboardingKey({})]);
    renderPage();
    const input = await screen.findByLabelText("Public key");
    fireEvent.change(input, { target: { value: OTHER_PUBLIC } });
    await waitFor(() => expect(stored()).toContain(OTHER_PUBLIC));
    fireEvent.change(input, {
      target: {
        value:
          "-----BEGIN PRIVATE KEY----- MC4CAQAwBQYDK2VwBCIEIFAKE -----END PRIVATE KEY-----",
      },
    });
    const refusal =
      "This is a private key: the one devices onboard with. Paste the public key of the pair";
    expect(await screen.findByText(refusal)).toBeInTheDocument();
    expect(stored()).not.toContain("PRIVATE KEY");
    expect(stored()).not.toContain(OTHER_PUBLIC);
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ message: refusal, color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("shows the key enrolled, and takes another with its fingerprint", async () => {
    // A key Core generated: stored with its fingerprint.
    serve([onboardingKey({ post_quantum: OTHER_FINGERPRINT })]);
    mocks.write.mockResolvedValue(onboardingKey({}));
    renderPage();
    const input = await screen.findByLabelText("Public key");
    expect(await screen.findByTestId("post-quantum-status")).toHaveTextContent(
      /^Post-quantum enrolled$/,
    );
    expect(
      screen.getByRole("button", { name: "Copy post-quantum fingerprint" }),
    ).toBeVisible();
    fireEvent.change(input, {
      target: { value: `${OTHER_PUBLIC}.${OTHER_FINGERPRINT}` },
    });
    // Another key: the saved one's status no longer applies.
    await waitFor(() =>
      expect(
        screen.queryByTestId("post-quantum-status"),
      ).not.toBeInTheDocument(),
    );
    await save();
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateOnboardingKey", {
        id: "ok1",
        public_key: `${OTHER_PUBLIC}.${OTHER_FINGERPRINT}`,
      }),
    );
  });

  it("refuses a malformed fingerprint", async () => {
    serve([onboardingKey({})]);
    renderPage();
    expect(await screen.findByTestId("post-quantum-status")).toHaveTextContent(
      /^Not post-quantum enrolled$/,
    );
    // No fingerprint to copy.
    expect(
      screen.queryByRole("button", { name: "Copy post-quantum fingerprint" }),
    ).toBeNull();
    fireEvent.change(screen.getByLabelText("Public key"), {
      target: { value: `${PUBLIC}.x` },
    });
    expect(
      await screen.findByText(/fingerprint of its post-quantum key: 44/),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({ color: "red" }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });

  it("refuses to save without a public key", async () => {
    serve([onboardingKey({})]);
    renderPage();
    fireEvent.change(await screen.findByLabelText("Public key"), {
      target: { value: "" },
    });
    expect(
      await screen.findByText("A public key is required"),
    ).toBeInTheDocument();
    await save();
    await waitFor(() =>
      expect(notifications.show).toHaveBeenCalledWith(
        expect.objectContaining({
          message: "A public key is required",
          color: "red",
        }),
      ),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });
});
