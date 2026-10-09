import { installDomShims, renderApp } from "@/test/render";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import FilePage from "./file";

const mocks = vi.hoisted(() => ({
  read: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  write: vi.fn<(type: string, params: unknown) => Promise<unknown>>(),
  admin: false,
  getUser: vi.fn(),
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
      getUser: mocks.getUser,
    }),
  };
});
// Monaco needs a real browser: a plain element holding the value.
vi.mock("mogh_ui", async (importOriginal) => ({
  ...(await importOriginal<typeof import("mogh_ui")>()),
  MonacoEditor: ({
    value,
    readOnly,
  }: {
    value: string;
    readOnly?: boolean;
  }) => (
    <pre data-testid="editor" data-readonly={String(!!readOnly)}>
      {value}
    </pre>
  ),
}));
// The sections and selectors around the page have their own reads
// and no part in these tests.
vi.mock("@/components/checkpoint-table", () => ({ default: () => null }));
vi.mock("@/components/logs-table", () => ({ default: () => null }));
vi.mock("@/components/node-breadcrumbs", () => ({ default: () => null }));
vi.mock("@/components/environment-name-multi-selector", () => ({
  default: () => null,
}));
vi.mock("@/components/resource-link", () => ({
  default: ({ id }: { id: string }) => <span>{id}</span>,
}));
vi.mock("@/components/sync-filesystem", () => ({
  default: () => <button>Sync</button>,
}));

/** A hand-managed filesystem the client may write, and a file on
 * it. */
const FILESYSTEM = {
  id: "fs1",
  name: "configs",
  write: true,
  encryption_key: "k1",
  checkpointing: Types.CheckpointingMode.Enabled,
  interpolation: Types.InterpolationMode.Brackets,
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as unknown as Types.FilesystemRecord;

const FILE = {
  id: "node-app",
  filesystem: "fs1",
  inode: 6,
  parent: 1,
  name: "app.env",
  kind: Types.NodeKind.File,
  perm: 0o644,
  checkpointing: Types.CheckpointingMode.Inherit,
  interpolation: Types.InterpolationMode.Inherit,
  encryption_key: "k1",
  data: "LOG_LEVEL=info",
  created_at: "2026-09-23T10:00:00Z",
  updated_at: "2026-09-23T10:00:00Z",
} as unknown as Types.NodeEntity;

function serve() {
  mocks.read.mockImplementation(async (type) => {
    switch (type) {
      case "GetCoreInfo":
        return { title: "Cicada" };
      case "ListEncryptionKeys":
        return [{ id: "k1", name: "key-one", initialized: true }];
      case "GetFilesystemProvider":
        return { id: "fp1", name: "github", kind: "Git" };
      default:
        throw new Error(`unexpected read ${type}`);
    }
  });
  mocks.write.mockImplementation(async (type) => {
    if (type !== "RotateNodeEnvelopeKey") {
      throw new Error(`unexpected write ${type}`);
    }
    return FILE;
  });
}

const renderPage = (
  node: Types.NodeEntity = FILE,
  filesystem: Types.FilesystemRecord = FILESYSTEM,
) =>
  renderApp(
    <FilePage
      filesystem={filesystem}
      node={node}
      nodeError={undefined}
      interpolated={false}
      toggleInterpolated={() => {}}
      environments={[]}
      setEnvironments={() => {}}
    />,
  );

beforeAll(installDomShims);
beforeEach(() => {
  mocks.getUser.mockImplementation(async () => ({
    id: "user",
    admin: mocks.admin,
  }));
});
afterEach(() => {
  vi.clearAllMocks();
  mocks.admin = false;
});

describe("FilePage envelope", () => {
  it("rotates the file's envelope", async () => {
    serve();
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: "Rotate Envelope" }),
    );
    await waitFor(() =>
      expect(mocks.write).toHaveBeenCalledWith("RotateNodeEnvelopeKey", {
        id: "node-app",
      }),
    );
  });

  it("offers no rotation while the contents cannot be read", async () => {
    serve();
    renderPage({ ...FILE, data: null } as unknown as Types.NodeEntity);
    await screen.findByText(/Failed to read data/);
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).not.toBeInTheDocument();
  });
});

describe("FilePage permission", () => {
  it("refuses a mode above 0o7777 as Core does", async () => {
    serve();
    renderPage();
    const input = await screen.findByDisplayValue("0o644");
    await waitFor(() => expect(input).toBeEnabled());
    fireEvent.change(input, { target: { value: "17777" } });
    expect(
      await screen.findByText(
        "Invalid perm 0o17777: a file mode is at most 0o7777",
      ),
    ).toBeInTheDocument();
  });
});

describe("FilePage write access", () => {
  it("offers the edits with write access", async () => {
    serve();
    renderPage();
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "false",
    );
    expect(screen.getByRole("button", { name: "Reset" })).toBeInTheDocument();
    expect(screen.getByTitle("Rename")).toBeInTheDocument();
    expect(document.querySelector("[class*='lucide-trash']")).not.toBeNull();
    expect(screen.getByDisplayValue("0o644")).toBeEnabled();
  });

  it("is view only without write access", async () => {
    serve();
    renderPage(FILE, { ...FILESYSTEM, write: false });
    expect(await screen.findByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "true",
    );
    expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
    expect(screen.queryByTitle("Rename")).toBeNull();
    expect(document.querySelector("[class*='lucide-trash']")).toBeNull();
    expect(screen.getByDisplayValue("0o644")).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Rotate Envelope" }),
    ).toBeNull();
  });
});

describe("FilePage sourced filesystem", () => {
  const SOURCED = {
    ...FILESYSTEM,
    provider: "fp1",
    repo: "acme/configs",
  } as unknown as Types.FilesystemRecord;

  it("leaves the manual sync to admins", async () => {
    serve();
    renderPage(FILE, SOURCED);
    await waitFor(() => expect(mocks.getUser).toHaveBeenCalled());
    await screen.findByTestId("editor");
    expect(screen.queryByRole("button", { name: "Sync" })).toBeNull();
  });

  it("offers it to an admin", async () => {
    mocks.admin = true;
    serve();
    renderPage(FILE, SOURCED);
    expect(
      await screen.findByRole("button", { name: "Sync" }),
    ).toBeInTheDocument();
    // The source holds the contents and name: no edits here.
    expect(screen.getByTestId("editor")).toHaveAttribute(
      "data-readonly",
      "true",
    );
    expect(screen.queryByTitle("Rename")).toBeNull();
  });
});
