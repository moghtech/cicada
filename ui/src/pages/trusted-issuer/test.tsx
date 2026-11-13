import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import TrustedIssuer from "./index";
import LoginProvider from "../login-provider";
import SettingsLogin from "../settings/login";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  user: { loaded: false, admin: false },
  /** The props cicada handed mogh_ui's pages and tables, by name. */
  rendered: [] as { name: string; props: Record<string, unknown> }[],
}));

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));
vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));
// The pages and tables are mogh_ui's: what cicada hands them is the
// part under test. The auth api listings stay empty.
vi.mock("mogh_ui", async (importOriginal) => {
  const actual = await importOriginal<typeof import("mogh_ui")>();
  const recorded = (name: string) => (props: Record<string, unknown>) => {
    mocks.rendered.push({ name, props });
    return null;
  };
  return {
    ...actual,
    LoginProviderPage: recorded("LoginProviderPage"),
    TrustedIssuerPage: recorded("TrustedIssuerPage"),
    LoginProvidersTable: recorded("LoginProvidersTable"),
    TrustedIssuersTable: recorded("TrustedIssuersTable"),
    useExternalLoginProviders: () => ({ data: [] }),
    useTrustedIssuers: () => ({ data: [] }),
  };
});
vi.mock("cicada_client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("cicada_client")>();
  return {
    ...actual,
    CicadaClient: () => ({
      read: mocks.read,
      getUser: async () => {
        mocks.user.loaded = true;
        return mocks.user.admin
          ? { id: "admin", admin: true }
          : { id: "member", admin: false };
      },
    }),
  };
});
// The logs have their own reads and no part in the gate.
vi.mock("@/components/logs-table", () => ({ default: () => null }));

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.user.loaded = false;
  mocks.user.admin = false;
  mocks.rendered.length = 0;
});

function serve() {
  mocks.read.mockImplementation(async (type) => {
    if (type === "GetCoreInfo") return { title: "Cicada" };
    // A member, no admin.
    if (type === "GetMyAccess") return { admin: false, grants: [] };
    throw new Error(`unexpected read ${type}`);
  });
}

/** The reads of an admin, the listings empty. */
function serveAdmin() {
  mocks.user.admin = true;
  mocks.read.mockImplementation(async (type) => {
    if (type === "GetCoreInfo") return { title: "Cicada" };
    if (type === "GetMyAccess") return { admin: true, grants: [] };
    if (
      type === "ListLoginProviders" ||
      type === "ListTrustedIssuers" ||
      type === "ListGroups"
    ) {
      return [];
    }
    throw new Error(`unexpected read ${type}`);
  });
}

/** The reads made, by type. */
const reads = () => mocks.read.mock.calls.map(([type]) => type);

/** The props of the mogh_ui component rendered under `name`. */
async function propsOf(name: string) {
  await waitFor(() =>
    expect(mocks.rendered.map((item) => item.name)).toContain(name),
  );
  return mocks.rendered.find((item) => item.name === name)!.props;
}

describe("trusted issuers for a non-admin", () => {
  it("explains the issuer page instead of requesting the admin listings", async () => {
    serve();
    renderApp(<TrustedIssuer />, {
      path: "/trusted-issuers/:trustedIssuer",
      at: "/trusted-issuers/issuer_1",
    });
    expect(
      await screen.findByText(
        "Only admins can manage trusted issuers. They decide who logs in and which groups they join.",
      ),
    ).toBeInTheDocument();
    await waitFor(() => expect(mocks.user.loaded).toBe(true));
    expect(reads()).not.toContain("ListTrustedIssuers");
    expect(reads()).not.toContain("ListGroups");
  });
});

describe("login providers for a non-admin", () => {
  it("explains the provider page instead of requesting the admin listing", async () => {
    serve();
    renderApp(<LoginProvider />, {
      path: "/login-providers/:loginProvider",
      at: "/login-providers/loginprov_1",
    });
    expect(
      await screen.findByText(/^Only admins can manage login providers\./),
    ).toBeInTheDocument();
    await waitFor(() => expect(mocks.user.loaded).toBe(true));
    expect(reads()).not.toContain("ListLoginProviders");
  });
});

// Core refuses a provider's admin groups and a rule's admin flag
// (400): a provider or a rule makes no admin. The pages don't offer
// them.
describe("the admin inputs mogh_ui offers", () => {
  it("are off on the login provider page", async () => {
    serveAdmin();
    renderApp(<LoginProvider />, {
      path: "/login-providers/:loginProvider",
      at: "/login-providers/lpOidc0000000001",
    });
    const props = await propsOf("LoginProviderPage");
    expect(props.id).toBe("lpOidc0000000001");
    expect(props.adminGroups).toBe(false);
  });

  it("are off on the trusted issuer page", async () => {
    serveAdmin();
    renderApp(<TrustedIssuer />, {
      path: "/trusted-issuers/:trustedIssuer",
      at: "/trusted-issuers/wlIssuerGithub01",
    });
    const props = await propsOf("TrustedIssuerPage");
    expect(props.id).toBe("wlIssuerGithub01");
    expect(props.ruleAdmin).toBe(false);
  });

  it("are off in the trusted issuers table", async () => {
    serveAdmin();
    renderApp(<SettingsLogin />);
    const props = await propsOf("TrustedIssuersTable");
    expect(props.ruleAdmin).toBe(false);
  });
});
