import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EnvFileModal from "./env-file-modal";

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

/** Serves the environment's local env file (`local_only`), which
 * answers or fails. */
function serve({ local }: { local: unknown }) {
  mocks.read.mockImplementation(async (type, params) => {
    const p = params as { local_only?: boolean };
    if (type !== "GetEnvironmentEnvFile" || !p.local_only) {
      throw new Error(`unexpected read ${type}`);
    }
    if (local instanceof Error) throw local.cause;
    return local;
  });
}

/** A refused read, as the client rejects it. */
const refused = (status: number, error: string, trace: string[] = []) =>
  new Error("refused", { cause: { status, result: { error, trace } } });

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

describe("EnvFileModal", () => {
  it("shows a failed read in place of an empty, saveable editor", async () => {
    serve({ local: refused(409, "Encryption key not initialized") });
    renderApp(<EnvFileModal environment="prod-id" write />);
    fireEvent.click(screen.getByRole("button", { name: "Edit as .env" }));

    expect(
      await screen.findByText("Encryption key not initialized"),
    ).toBeVisible();
    expect(screen.queryByTestId("editor")).not.toBeInTheDocument();
    // No blank file to save, with or without deleting what is
    // "missing" from it.
    expect(
      screen.queryByRole("button", { name: "Save" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByLabelText("Delete secrets missing from the file"),
    ).not.toBeInTheDocument();
  });

  it("only reads the local file", async () => {
    serve({ local: { env_file: "OWN=1\n" } });
    renderApp(<EnvFileModal environment="prod-id" write />);
    fireEvent.click(screen.getByRole("button", { name: "Edit as .env" }));

    expect(await screen.findByTestId("editor")).toHaveTextContent("OWN=1");
    // The resolved (inherited / mapped) file is the full environment
    // modal's: no toggle for it here, and no read of it.
    expect(screen.queryByLabelText("Show inherited")).not.toBeInTheDocument();
    expect(screen.getAllByTestId("editor")).toHaveLength(1);
    expect(mocks.read).toHaveBeenCalledTimes(1);
    expect(mocks.read).toHaveBeenCalledWith("GetEnvironmentEnvFile", {
      environments: ["prod-id"],
      local_only: true,
    });
  });

  /** Deleting the secrets missing from the file archives them: it
   * takes `secret:delete`. */
  it.each([
    [true, "offers"],
    [false, "leaves out"],
  ])("deleteUnlisted %s: %s the delete of missing secrets", async (offered) => {
    serve({ local: { env_file: "OWN=1\n" } });
    renderApp(
      <EnvFileModal environment="prod-id" write deleteUnlisted={offered} />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Edit as .env" }));
    await screen.findByTestId("editor");
    expect(screen.getByRole("button", { name: "Save" })).toBeInTheDocument();
    expect(
      !!screen.queryByLabelText("Delete secrets missing from the file"),
    ).toBe(offered);
  });
});
