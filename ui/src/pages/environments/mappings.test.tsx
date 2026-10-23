import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { useParams } from "react-router-dom";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import SecretMappingsTable from "./mappings";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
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
      getUser: async () => ({ id: "admin", admin: mocks.admin }),
    }),
  };
});
// The create form and the provider links have their own reads and
// no part in these tests.
vi.mock("@/create/secret-mapping", () => ({
  default: () => <button>Create Secret Mapping</button>,
}));
vi.mock("@/components/resource-link", () => ({
  default: ({ resource }: { resource?: { name: string } }) => (
    <span>{resource?.name}</span>
  ),
  EnvironmentLink: () => null,
}));

const mapping = (
  id: string,
  name: string,
  environment: string,
): Types.SecretMappingRecord => ({
  id,
  name,
  environment,
  provider: "sp1",
  position: 0,
  mode: Types.SecretMappingMode.Map,
  path: "secret/app",
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
});

const MAPPINGS = [
  mapping("map-prod", "prod-vault", "prod-id"),
  mapping("map-app", "app-vault", "app-id"),
];

/** The environment page's mappings section: the route's environment
 * feeds the table, which stays mounted from one environment to the
 * next (the page reuses its element). */
function EnvironmentMappings() {
  const { environment } = useParams() as { environment: string };
  return <SecretMappingsTable environment={environment} />;
}

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = true;
});

describe("SecretMappingsTable", () => {
  it("drops the selection when it moves on to another environment", async () => {
    mocks.read.mockImplementation(async (type, params) => {
      if (type !== "ListSecretMappings") {
        throw new Error(`unexpected read ${type}`);
      }
      const { environment } = params as { environment: string };
      return MAPPINGS.filter((m) => m.environment === environment);
    });
    mocks.write.mockResolvedValue([]);
    const { navigate } = renderApp(<EnvironmentMappings />, {
      path: "/environments/:environment",
      at: "/environments/prod-id",
    });
    await screen.findByText("prod-vault");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select row" }));
    expect(
      screen.getByRole("button", { name: "Delete Secret Mapping" }),
    ).toBeEnabled();

    // The parent's breadcrumb: the table now lists the parent's
    // mappings, so the selection of the child's must not survive.
    await navigate("/environments/app-id");
    await screen.findByText("app-vault");
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Delete Secret Mappings" }),
      ).toBeDisabled(),
    );
    expect(mocks.write).not.toHaveBeenCalled();
  });
});

describe("SecretMappingsTable capabilities", () => {
  /** A member holding the mapping capabilities on `prod-id` alone,
   * listing both environments' mappings (the provider page's
   * table). */
  function serve(capabilities: string[]) {
    mocks.admin = false;
    mocks.read.mockImplementation(async (type) => {
      switch (type) {
        case "GetMyAccess":
          return {
            admin: false,
            grants: capabilities.map((capability) => ({
              capability,
              all: false,
              ids: ["prod-id"],
            })),
          };
        case "ListSecretMappings":
          return MAPPINGS;
        default:
          throw new Error(`unexpected read ${type}`);
      }
    });
  }
  const select = (name: string) =>
    screen
      .getByText(name)
      .closest("tr")!
      .querySelector("input[type=checkbox]") as HTMLInputElement;

  it("offers the create where the client holds mapping:create", async () => {
    serve(["mapping:create"]);
    const { navigate } = renderApp(<EnvironmentMappings />, {
      path: "/environments/:environment",
      at: "/environments/prod-id",
    });
    expect(
      await screen.findByRole("button", { name: "Create Secret Mapping" }),
    ).toBeInTheDocument();
    await navigate("/environments/app-id");
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Create Secret Mapping" }),
      ).not.toBeInTheDocument(),
    );
  });

  it("lets select only the mappings the client may delete", async () => {
    serve(["mapping:delete"]);
    renderApp(<SecretMappingsTable provider="sp1" />);
    await screen.findByText("prod-vault");
    await waitFor(() => expect(select("prod-vault")).toBeEnabled());
    expect(select("app-vault")).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Create Secret Mapping" }),
    ).not.toBeInTheDocument();
  });
});
