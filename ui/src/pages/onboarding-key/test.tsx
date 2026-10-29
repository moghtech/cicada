import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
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
// The logs below the settings have their own reads and no part in
// these tests.
vi.mock("@/components/logs-table", () => ({ default: () => null }));

const onboardingKey = (
  over: Partial<Types.OnboardingKeyRecord>,
): Types.OnboardingKeyRecord => ({
  id: "ok1",
  name: "key-one",
  public_key: "MCowBQYDK2VwAyEAkm0q3lbBqVgNn6mRzQAQ0UQZdUXBi9wOyKCSi6ijt5s=",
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
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Save groups" })).toBeEnabled(),
    );

    // The other key holds the same (no) groups: nothing on the page
    // tells the records apart but the id.
    await navigate("/onboarding-keys/ok2");
    await screen.findByText("key-two");
    expect(screen.getByRole("button", { name: "Save groups" })).toBeDisabled();
    expect(screen.queryByText("ops")).not.toBeInTheDocument();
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
    expect(screen.getByRole("button", { name: "Save groups" })).toBeDisabled();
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
    const save = screen.getByRole("button", { name: "Save groups" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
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
    expect(screen.queryByText("Public Key:")).not.toBeInTheDocument();
    const save = screen.getByRole("button", {
      name: "Save trusted issuer rule",
    });
    expect(save).toBeDisabled();
    // Another issuer: its rule is still to pick.
    fireEvent.click(selectInput("Trusted issuer"));
    fireEvent.click(await screen.findByRole("option", { name: "GitHub (gh)" }));
    expect(save).toBeDisabled();
    fireEvent.click(selectInput("Rule"));
    fireEvent.click(
      await screen.findByRole("option", { name: "Deploy (deploy)" }),
    );
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("UpdateOnboardingKey", {
        id: "ok3",
        issuer_id: "gh",
        rule_id: "deploy",
      }),
    );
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
    const save = screen.getByRole("button", { name: "Save groups" });
    await waitFor(() => expect(save).toBeEnabled());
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
    expect(
      await screen.findByText("Pick at least one of your managed groups."),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save groups" })).toBeDisabled();
  });

  /** A key of no group takes the capability on every group: managing
   * some groups does not reach it. */
  it("is view only on a key of no group", async () => {
    asOpsManager();
    serve([onboardingKey({ groups: [] })]);
    renderPage();
    await screen.findByPlaceholderText("Select groups");
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetMyAccess", {}),
    );
    expect(screen.queryByTitle("Rename")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save groups" })).toBeDisabled();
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
    expect(screen.getByRole("button", { name: "Save groups" })).toBeDisabled();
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
    expect(screen.queryByLabelText("Save public key")).not.toBeInTheDocument();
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
