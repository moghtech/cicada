import { installDomShims, renderApp } from "@/test/render";
import { act, screen, waitFor } from "@testing-library/react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { LogsTable } from "./index";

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
      getUser: async () => ({ id: "admin", admin: true }),
    }),
  };
});

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

/** The params of the last ListLogs request. */
function lastListLogs() {
  const calls = mocks.read.mock.calls.filter(([type]) => type === "ListLogs");
  return calls.at(-1)?.[1] as Record<string, unknown> | undefined;
}

describe("LogsTable", () => {
  it("reads its filters from the url, dropping values it doesn't know", async () => {
    // Every selector's options, and the listing, are empty.
    mocks.read.mockResolvedValue([]);
    renderApp(<LogsTable tableKey="logs-test" urlFilters />, {
      at: "/?operations=Read,Bogus&kinds=Secret,NotAKind&failed=true&methods=GetSecret&search=db%20url",
    });
    await waitFor(() =>
      expect(lastListLogs()).toEqual(
        expect.objectContaining({
          // An unknown enum value would 400 the whole listing.
          operations: [Types.LogOperation.Read],
          target_kinds: [Types.LogTargetKind.Secret],
          failed: true,
          methods: ["GetSecret"],
          terms: ["db", "url"],
        }),
      ),
    );
  });

  it("takes anything but true / false as no status filter", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<LogsTable tableKey="logs-test" urlFilters />, {
      at: "/?failed=maybe",
    });
    await waitFor(() => expect(lastListLogs()).toBeDefined());
    expect(lastListLogs()!.failed).toBeUndefined();
  });

  it("keeps an embedded table's filters out of the url, pinned to its lock", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<LogsTable tableKey="logs-test" lock={{ target: "sec_1" }} />, {
      // The page's own query is no filter of the embedded table.
      at: "/?operations=Delete",
    });
    await waitFor(() =>
      expect(lastListLogs()).toEqual(
        expect.objectContaining({ targets: ["sec_1"], operations: [] }),
      ),
    );
  });
});

describe("LogsTable rows", () => {
  const log = (id: string, method: string) => ({
    id,
    method,
    operation: Types.LogOperation.Read,
    actor: { kind: "User", id: "u1", name: "ada" },
    target: { kind: "Secret", id: "s1", name: "DB_URL", environments: [] },
    ip: "10.0.0.1",
    count: 1,
    created_at: "2026-10-08T10:00:00Z",
    updated_at: "2026-10-08T10:00:00Z",
  });

  it("keep their record when new ones arrive above them", async () => {
    let rows = [log("l1", "GetSecretA"), log("l2", "GetSecretB")];
    mocks.read.mockImplementation(async (type) =>
      type === "ListLogs" ? rows : [],
    );
    let client: QueryClient | undefined;
    function Probe() {
      client = useQueryClient();
      return null;
    }
    renderApp(
      <>
        <Probe />
        <LogsTable tableKey="logs-test" />
      </>,
    );
    /** The table row showing `method` (the method filter suggests
     * the methods in view too). */
    const row = (method: string) =>
      screen
        .getAllByText(method)
        .find((element) => element.closest("tr"))!
        .closest("tr");
    await waitFor(() => expect(row("GetSecretA")).toBeTruthy());
    const before = row("GetSecretA");
    // A newer record lands on top, as the polled listing does.
    rows = [log("l3", "GetSecretC"), ...rows];
    await act(() => client!.invalidateQueries({ queryKey: ["ListLogs"] }));
    await waitFor(() => expect(row("GetSecretC")).toBeTruthy());
    // The same row element still shows the same record: its cells
    // (an open tooltip, say) stay with it.
    expect(row("GetSecretA")).toBe(before);
  });
});

describe("LogsTable target", () => {
  /** A checkpoint's name is empty unless one was given (a create's
   * first checkpoint included): the record's id names it then. */
  it("names an unnamed checkpoint by its id", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "ListLogs"
        ? [
            {
              id: "l1",
              method: "DeleteCheckpoint",
              operation: Types.LogOperation.Delete,
              actor: { kind: "User", id: "u1", name: "ada" },
              target: {
                kind: "Checkpoint",
                id: "cp-1",
                name: "",
                environments: [],
              },
              ip: "10.0.0.1",
              count: 1,
              created_at: "2026-10-08T10:00:00Z",
              updated_at: "2026-10-08T10:00:00Z",
            },
          ]
        : [],
    );
    renderApp(<LogsTable tableKey="logs-test" />);
    const link = (await screen.findByText("cp-1")).closest("a");
    expect(link).toHaveAttribute("href", "/checkpoints/cp-1");
  });
});
