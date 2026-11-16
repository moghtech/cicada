import { installDomShims, renderApp } from "@/test/render";
import { act, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { Folder } from "lucide-react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import HomePage, { Ranking } from "./index";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      getUser: async () => ({ id: "member", admin: false }),
    }),
  };
});
// The chart and the logs table have their own reads and rendering.
vi.mock("@/components/activity-chart", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({
  default: () => null,
  LogsTable: () => <p>logs table</p>,
}));

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

describe("Ranking", () => {
  it("shows a purged resource as deleted, without a link", () => {
    // GetActivity names a purged filesystem `null` (serde's None).
    const purged = {
      id: "fs-gone",
      name: null,
      reads: 3,
      writes: 0,
      errors: 0,
    } as unknown as Types.ResourceActivity;
    renderApp(
      <Ranking
        title="Most accessed filesystems"
        icon={Folder}
        empty=""
        rows={[
          {
            key: purged.id,
            name: purged.name,
            path: `/filesystems/${purged.id}`,
            value: 3,
            errors: 0,
          },
        ]}
      />,
    );
    expect(screen.getByText("Deleted")).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
});

/** A member holding the global `grants`, `health` the issues Core
 * reports. The activity stays on its way: its section's reads are
 * what count. */
function serve(grants: string[], health: Types.HealthIssue[] = []) {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetMyAccess":
        return {
          admin: false,
          grants: grants.map((capability) => ({
            capability,
            all: true,
            ids: [],
          })),
        };
      case "GetCounts":
        return { environments: 2, access: { users: 3, enabled_users: 3 } };
      case "GetHealth":
        return health;
      case "GetActivity":
        return new Promise(() => {});
      default:
        return [];
    }
  });
}
const reads = () => mocks.read.mock.calls.map(([type]) => type);

async function renderHome() {
  renderApp(<HomePage />);
  await waitFor(() => expect(reads()).toContain("GetMyAccess"));
  await act(async () => {});
}

describe("HomePage capabilities", () => {
  it("reads no counts, health, activity or logs without their capabilities", async () => {
    serve([]);
    await renderHome();
    expect(reads()).not.toContain("GetCounts");
    expect(reads()).not.toContain("GetHealth");
    expect(reads()).not.toContain("GetActivity");
    expect(screen.queryByText("Environments")).not.toBeInTheDocument();
    expect(screen.queryByText("logs table")).not.toBeInTheDocument();
  });

  it("shows the counts with count:read, each access tile with its page's capability", async () => {
    serve(["count:read", "user:read"]);
    await renderHome();
    expect(await screen.findByText("Users")).toBeInTheDocument();
    expect(screen.queryByText("Devices")).not.toBeInTheDocument();
    expect(screen.queryByText("Policies")).not.toBeInTheDocument();
    // The content tiles take their listings too.
    expect(screen.queryByText("Environments")).not.toBeInTheDocument();
  });

  /** A content tile shows to its page's listing capability, as the
   * sidebar link does: GetCounts' figure of a kind the client does
   * not list is no page it may open. */
  it("shows each content tile with its listing's capability", async () => {
    serve(["count:read", "environment:list", "encryption_key:list"]);
    await renderHome();
    expect(
      (await screen.findByText("Environments")).closest("a"),
    ).toHaveAttribute("href", "/environments");
    expect(screen.getByText("Encryption keys").closest("a")).toHaveAttribute(
      "href",
      "/encryption-keys",
    );
    expect(screen.queryByText("Filesystems")).not.toBeInTheDocument();
  });

  it("shows no content tile to another content capability", async () => {
    serve([
      "count:read",
      "user:read",
      "secret:read",
      "file:read",
      "filesystem:create",
      "encryption_key:read",
    ]);
    await renderHome();
    expect(await screen.findByText("Users")).toBeInTheDocument();
    for (const title of ["Environments", "Filesystems", "Encryption keys"]) {
      expect(screen.queryByText(title)).not.toBeInTheDocument();
    }
  });

  /** The providers tile opens the Settings page's Providers tab: it
   * shows to `provider:list`, as the tab does. */
  it("shows the providers tile with provider:list", async () => {
    serve(["count:read", "provider:list"]);
    await renderHome();
    expect((await screen.findByText("Providers")).closest("a")).toHaveAttribute(
      "href",
      "/settings/providers",
    );
  });

  it("shows no providers tile to another provider capability", async () => {
    serve(["count:read", "environment:list", "provider:read"]);
    await renderHome();
    expect(await screen.findByText("Environments")).toBeInTheDocument();
    expect(screen.queryByText("Providers")).not.toBeInTheDocument();
  });

  /** device:list lists the devices: their tile shows to it, not to
   * another device capability. */
  it("shows the devices tile with device:list", async () => {
    serve(["count:read", "device:list"]);
    await renderHome();
    expect(await screen.findByText("Devices")).toBeInTheDocument();
    expect(screen.queryByText("Users")).not.toBeInTheDocument();
  });

  it("shows no devices tile to another device capability", async () => {
    serve(["count:read", "environment:list", "device:update"]);
    await renderHome();
    expect(await screen.findByText("Environments")).toBeInTheDocument();
    expect(screen.queryByText("Devices")).not.toBeInTheDocument();
  });

  /** The policies tile counts the onboarding keys where
   * onboarding_key:list lists them. */
  it("counts the onboarding keys with onboarding_key:list", async () => {
    serve(["count:read", "policy:read", "onboarding_key:list"]);
    await renderHome();
    expect(await screen.findByText("Policies")).toBeInTheDocument();
    expect(screen.getByText("onboarding keys")).toBeInTheDocument();
  });

  it("counts no onboarding keys without it", async () => {
    serve(["count:read", "policy:read"]);
    await renderHome();
    expect(await screen.findByText("Policies")).toBeInTheDocument();
    expect(screen.queryByText("onboarding keys")).not.toBeInTheDocument();
  });

  /** Another onboarding key capability counts nothing: the list is
   * held itself. */
  it("counts no onboarding keys with their read alone", async () => {
    serve(["count:read", "policy:read", "onboarding_key:read"]);
    await renderHome();
    expect(await screen.findByText("Policies")).toBeInTheDocument();
    expect(screen.queryByText("onboarding keys")).not.toBeInTheDocument();
  });

  it("shows the activity and the logs with log:read", async () => {
    serve(["log:read"]);
    await renderHome();
    expect(await screen.findByText("logs table")).toBeInTheDocument();
    expect(reads()).toContain("GetActivity");
    expect(reads()).not.toContain("GetCounts");
  });
});

describe("HomePage health", () => {
  const { Critical, Warning } = Types.HealthSeverity;
  const DAY_MS = 24 * 60 * 60 * 1000;
  const expired = new Date(Date.now() - DAY_MS).toISOString();
  // Two days and an hour off: still "2 days" when the page renders.
  const expiring = new Date(Date.now() + 2 * DAY_MS + DAY_MS / 24);
  /** One issue of each kind, in Core's order: the critical ones
   * first, then by kind. */
  const ISSUES: Types.HealthIssue[] = [
    {
      kind: Types.HealthIssueKind.KeyUninitialized,
      severity: Critical,
      id: "enckey_vault",
      name: "vault",
    },
    {
      kind: Types.HealthIssueKind.SyncFailed,
      severity: Critical,
      id: "fs_configs",
      name: "configs",
      error: "Failed to fetch the repo: authentication required",
    },
    {
      kind: Types.HealthIssueKind.AppKeyMoveIncomplete,
      severity: Warning,
      id: "enckey_app",
      name: "app",
      remaining: 2,
    },
    {
      kind: Types.HealthIssueKind.CipherConversionIncomplete,
      severity: Warning,
      id: "enckey_app",
      name: "app",
      remaining: 1,
    },
    {
      kind: Types.HealthIssueKind.FilesystemRotationIncomplete,
      severity: Warning,
      id: "fs_configs",
      name: "configs",
      remaining: 1,
    },
    {
      kind: Types.HealthIssueKind.EnvironmentRotationIncomplete,
      severity: Warning,
      id: "env_prod",
      name: "app/prod",
      remaining: 1200,
    },
    {
      kind: Types.HealthIssueKind.OnboardingKeyExpired,
      severity: Warning,
      id: "ok_old",
      name: "old-fleet",
      expires_at: expired,
    },
    {
      kind: Types.HealthIssueKind.OnboardingKeyExpiring,
      severity: Warning,
      id: "ok_pods",
      name: "pods",
      expires_at: expiring.toISOString(),
    },
  ];

  /** Each issue card: its link, then its state, name and detail. */
  const cards = () =>
    screen
      .getAllByRole("link")
      .map((card) => [
        card.getAttribute("href"),
        ...[...card.querySelectorAll("p")].map((text) => text.textContent),
      ]);

  it("shows each issue with its state, link and detail, in Core's order", async () => {
    serve(["health:read"], ISSUES);
    await renderHome();
    expect(
      await screen.findByText("What needs attention."),
    ).toBeInTheDocument();
    expect(cards()).toEqual([
      [
        "/encryption-keys/enckey_vault",
        "UNINITIALIZED",
        "vault",
        "Data under this key cannot be read until it is initialized.",
      ],
      [
        "/filesystems/fs_configs",
        "SYNC ERROR",
        "configs",
        "Failed to fetch the repo: authentication required",
      ],
      [
        "/encryption-keys/enckey_app",
        "MOVE INCOMPLETE",
        "app",
        "2 app secrets are still encrypted under another key. Set the app key again to finish.",
      ],
      [
        "/encryption-keys/enckey_app",
        "RE-ENCRYPTION INCOMPLETE",
        "app",
        "1 item under this key is still encrypted with another cipher. Set the cipher again to finish.",
      ],
      [
        "/filesystems/fs_configs",
        "ROTATION INCOMPLETE",
        "configs",
        "1 file is still encrypted under the previous key. Save the filesystem's key again to finish.",
      ],
      [
        "/environments/env_prod",
        "ROTATION INCOMPLETE",
        "app/prod",
        `${(1200).toLocaleString()} secrets are still encrypted under the previous key. Save the environment's key again to finish.`,
      ],
      [
        "/onboarding-keys/ok_old",
        "EXPIRED",
        "old-fleet",
        `Expired ${new Date(expired).toLocaleString()}. Devices can no longer onboard with it; disable or delete it.`,
      ],
      [
        "/onboarding-keys/ok_pods",
        "EXPIRING",
        "pods",
        `Expires in 2 days (${expiring.toLocaleString()}).`,
      ],
    ]);
    // The tally, by severity.
    expect(screen.getAllByText("2 critical").length).toBeGreaterThan(0);
    expect(screen.getAllByText("6 warnings").length).toBeGreaterThan(0);
    expect(reads()).not.toContain("ListEncryptionKeys");
    expect(reads()).not.toContain("ListOnboardingKeys");
  });

  it("asks for no health without health:read", async () => {
    serve(["count:read", "environment:list"], ISSUES);
    await renderHome();
    expect(await screen.findByText("Environments")).toBeInTheDocument();
    expect(reads()).not.toContain("GetHealth");
    expect(screen.queryByText("UNINITIALIZED")).not.toBeInTheDocument();
  });

  it("shows no Health section with nothing to report", async () => {
    serve(["health:read"]);
    await renderHome();
    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("GetHealth", {}),
    );
    await act(async () => {});
    expect(screen.queryByText("Health")).not.toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
});
