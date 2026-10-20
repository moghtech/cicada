import { installDomShims, renderApp } from "@/test/render";
import { notifications } from "@mantine/notifications";
import { screen } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { ProviderAuthRow, runProviderSave } from "./provider-config";

vi.mock("@mantine/notifications", () => ({
  notifications: { show: vi.fn() },
}));

beforeAll(installDomShims);
afterEach(() => vi.clearAllMocks());

describe("runProviderSave", () => {
  it("refuses a plan with an error, sending nothing", async () => {
    const update = vi.fn(async () => {});
    const moveKey = vi.fn(async () => {});
    await expect(
      runProviderSave(
        { error: "Enter the credential again", update: {} },
        update,
        moveKey,
      ),
    ).rejects.toThrow("Enter the credential again");
    expect(notifications.show).toHaveBeenCalledWith({
      message: "Enter the credential again",
      color: "red",
    });
    expect(update).not.toHaveBeenCalled();
    expect(moveKey).not.toHaveBeenCalled();
  });

  it("updates, then moves the credential's key", async () => {
    const calls: string[] = [];
    await runProviderSave(
      { update: { id: "p" }, moveKey: { id: "p", encryption_key: "k" } },
      async () => void calls.push("update"),
      async () => void calls.push("moveKey"),
    );
    expect(calls).toEqual(["update", "moveKey"]);
  });
});

describe("ProviderAuthRow", () => {
  it("names the api key, the signing key, or the workload identity", () => {
    renderApp(
      <>
        <ProviderAuthRow credentialId="K_abc_K" />
        <ProviderAuthRow credentialId={null} />
        <ProviderAuthRow credentialId={null} jwtPath="/run/token" />
      </>,
    );
    expect(screen.getByText(/K_abc_K/)).toBeInTheDocument();
    expect(screen.getByText("Signing Key")).toBeInTheDocument();
    expect(screen.getByText("Workload Identity")).toBeInTheDocument();
  });
});
