import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { Types } from "cicada_client";
import FullEnvironmentModal from "./full-environment-modal";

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
  return { ...actual, CicadaClient: () => ({ read: mocks.read }) };
});
// Monaco needs a real browser: a plain element holding the value.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: ({ value }: { value: string }) => (
    <pre data-testid="editor">{value}</pre>
  ),
}));

const environment = (
  record: Partial<Types.EnvironmentRecord>,
): Types.EnvironmentRecord => ({
  id: "app-id",
  name: "app",
  path: "app",
  description: "",
  // Reading the file takes `secret:read`.
  capabilities: [Types.Capability.SecretList, Types.Capability.SecretRead],
  created_at: "2026-09-30T00:00:00Z",
  updated_at: "2026-09-30T00:00:00Z",
  ...record,
});
const APP = environment({});
const PROD = environment({
  id: "prod-id",
  name: "prod",
  parent: "app-id",
  path: "app/prod",
});

/** Serves the environment's mappings and its resolved env file,
 * which answers or fails. */
function serve({
  mappings = [],
  resolved,
}: {
  mappings?: unknown[];
  resolved?: unknown;
}) {
  mocks.read.mockImplementation(async (type, params) => {
    switch (type) {
      case "ListSecretMappings":
        return mappings;
      case "GetEnvironmentEnvFile": {
        if ((params as { local_only?: boolean }).local_only) {
          throw new Error("unexpected local read");
        }
        if (resolved instanceof Error) throw resolved.cause;
        return resolved;
      }
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
}

/** A refused read, as the client rejects it. */
const refused = (status: number, error: string, trace: string[] = []) =>
  new Error("refused", { cause: { status, result: { error, trace } } });

const button = () =>
  screen.queryByRole("button", { name: "View full environment" });

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

describe("FullEnvironmentModal", () => {
  it("is not offered for a root without mappings", async () => {
    serve({});
    renderApp(<FullEnvironmentModal environment={APP} />);

    await waitFor(() =>
      expect(mocks.read).toHaveBeenCalledWith("ListSecretMappings", {
        environment: "app-id",
        limit: 1,
      }),
    );
    expect(button()).not.toBeInTheDocument();
  });

  it("is offered for a root with a mapping", async () => {
    serve({ mappings: [{ id: "mapping-id" }] });
    renderApp(<FullEnvironmentModal environment={APP} />);

    expect(
      await screen.findByRole("button", { name: "View full environment" }),
    ).toBeVisible();
  });

  it("shows a child's resolved file, view only", async () => {
    serve({ resolved: { env_file: "INHERITED=1\nOWN=2\n" } });
    renderApp(<FullEnvironmentModal environment={PROD} />);

    // A child always inherits: no mapping lookup to offer it.
    fireEvent.click(button()!);
    expect(await screen.findByTestId("editor")).toHaveTextContent(
      "INHERITED=1 OWN=2",
    );
    expect(screen.getByText("View only")).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
    expect(mocks.read).toHaveBeenCalledTimes(1);
    expect(mocks.read).toHaveBeenCalledWith("GetEnvironmentEnvFile", {
      environments: ["prod-id"],
      local_only: false,
    });
  });

  it("shows a failed read rather than an empty environment", async () => {
    serve({
      resolved: refused(500, "Secret mapping 'vault' failed to enumerate", [
        "connection refused",
      ]),
    });
    renderApp(<FullEnvironmentModal environment={PROD} />);
    fireEvent.click(button()!);

    expect(
      await screen.findByText(
        "Secret mapping 'vault' failed to enumerate | connection refused",
      ),
    ).toBeVisible();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
  });

  /** The file shows the values: without `secret:read` it is not
   * offered, and nothing is read. */
  it("is not offered without secret:read", async () => {
    serve({ mappings: [{ id: "mapping-id" }] });
    renderApp(
      <>
        <FullEnvironmentModal
          environment={{
            ...PROD,
            capabilities: [
              Types.Capability.SecretList,
              Types.Capability.SecretUpdate,
            ],
          }}
        />
        <FullEnvironmentModal
          environment={{ ...APP, capabilities: [Types.Capability.SecretList] }}
        />
      </>,
    );
    expect(button()).not.toBeInTheDocument();
    expect(mocks.read).not.toHaveBeenCalledWith(
      "ListSecretMappings",
      expect.anything(),
    );
  });
});
