import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import EnvFileModal from "./env-file-modal";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
}));

// The app entry (mounts the app and imports its styles).
vi.mock("@/main", () => ({ CICADA_BASE_URL: "http://cicada.test" }));
vi.mock("mogh_auth_client", async () => ({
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

const PROD = {
  id: "prod-id",
  name: "prod",
  parent: "app-id",
  path: "app/prod",
};

/** Serves the environment and its env file reads: the local file
 * (`local_only`) and the resolved one each answer or fail. */
function serve(files: { local: unknown; resolved?: unknown }) {
  mocks.read.mockImplementation(async (type, params) => {
    const p = params as { local_only?: boolean };
    switch (type) {
      case "GetEnvironment":
        return PROD;
      case "GetEnvironmentEnvFile": {
        const file = p.local_only ? files.local : files.resolved;
        if (file instanceof Error) throw file.cause;
        return file;
      }
      default:
        throw new Error(`unexpected read ${type}`);
    }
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

  it("shows a failed inherited read rather than an empty inheritance", async () => {
    serve({
      local: { env_file: "OWN=1\n" },
      resolved: refused(500, "Secret mapping 'vault' failed to enumerate", [
        "connection refused",
      ]),
    });
    renderApp(<EnvFileModal environment="prod-id" write />);
    fireEvent.click(screen.getByRole("button", { name: "Edit as .env" }));

    expect(await screen.findByTestId("editor")).toHaveTextContent("OWN=1");
    fireEvent.click(await screen.findByLabelText("Show inherited"));

    expect(
      await screen.findByText(
        "Secret mapping 'vault' failed to enumerate | connection refused",
      ),
    ).toBeVisible();
    // Only the local editor.
    expect(screen.getAllByTestId("editor")).toHaveLength(1);
  });
});
