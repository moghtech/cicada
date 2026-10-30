import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { Types } from "cicada_client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import HookRunsSection, { HookRunsTable } from "./index";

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

/** The params of the last ListHookRuns request. */
function lastListHookRuns() {
  const calls = mocks.read.mock.calls.filter(
    ([type]) => type === "ListHookRuns",
  );
  return calls.at(-1)?.[1] as Record<string, unknown> | undefined;
}

const run = (
  id: string,
  over: Partial<Types.HookRunRecord> = {},
): Types.HookRunRecord => ({
  id,
  device: "dev_1",
  hook: "app|exec=systemctl reload app",
  action: "exec systemctl reload app",
  trigger: Types.HookTrigger.Sync,
  mounts: ["app+prod"],
  mountpoints: ["/run/cicada/app/.env"],
  environments: ["app", "prod"],
  attempt: 1,
  max_attempts: 4,
  duration_ms: 1234,
  created_at: "2026-10-29T10:00:00Z",
  ...over,
});

describe("HookRunsTable", () => {
  it("pins the listing to the device, with the status filter", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<HookRunsTable device="dev_1" />);
    await waitFor(() =>
      expect(lastListHookRuns()).toEqual(
        expect.objectContaining({
          device: "dev_1",
          failed: undefined,
          terms: [],
        }),
      ),
    );
  });

  it("shows a run's status, attempt, error and output", async () => {
    mocks.read.mockImplementation(async (type) =>
      type === "ListHookRuns"
        ? [
            run("hookrun_1", { output: "stdout: reloaded" }),
            run("hookrun_2", {
              attempt: 2,
              trigger: Types.HookTrigger.Event,
              error: "exec: systemctl: exit status: 1",
            }),
          ]
        : [],
    );
    renderApp(<HookRunsTable device="dev_1" />);
    // The status badges render uppercased.
    await waitFor(() => expect(screen.getByText("SUCCESS")).toBeTruthy());
    expect(screen.getByText("FAILED")).toBeTruthy();
    // A retried attempt says which of how many it was.
    expect(screen.getByText("2/4")).toBeTruthy();
    expect(
      screen.getByText("exec: systemctl: exit status: 1"),
    ).toBeTruthy();
    expect(screen.getByText("stdout: reloaded")).toBeTruthy();
    expect(screen.getAllByText("1.2 s").length).toBe(2);
    expect(screen.getAllByText("app+prod").length).toBe(2);
  });
});

describe("HookRunsSection", () => {
  const device = {
    id: "dev_1",
    name: "test-device",
    groups: ["app"],
  } as unknown as Types.DeviceRecord;

  it("renders nothing without device:read on the device", () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<HookRunsSection device={device} readable={false} />);
    expect(screen.queryByText("Hook Runs")).toBeNull();
    expect(lastListHookRuns()).toBeUndefined();
  });

  it("lists the device's runs for a reader", async () => {
    mocks.read.mockResolvedValue([]);
    renderApp(<HookRunsSection device={device} readable />);
    expect(screen.getAllByText("Hook Runs").length).toBeGreaterThan(0);
    await waitFor(() =>
      expect(lastListHookRuns()).toEqual(
        expect.objectContaining({ device: "dev_1" }),
      ),
    );
  });
});
