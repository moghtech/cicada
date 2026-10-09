import { installDomShims, renderApp } from "@/test/render";
import { screen, waitFor } from "@testing-library/react";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { Types } from "cicada_client";
import ResourceLink, { EnvironmentLink } from "./resource-link";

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

beforeAll(installDomShims);
afterEach(() => {
  vi.clearAllMocks();
});

describe("EnvironmentLink", () => {
  it("links a path reference (a device's mount) to the environment's id", async () => {
    // GetEnvironment addresses by id or path.
    mocks.read.mockResolvedValue({
      id: "prod-id",
      name: "prod",
      parent: "app-id",
      path: "app/prod",
    });
    renderApp(<EnvironmentLink id="app/prod" />);

    const link = await screen.findByRole("link", { name: "app/prod" });
    expect(mocks.read).toHaveBeenCalledWith("GetEnvironment", {
      environment: "app/prod",
    });
    await waitFor(() =>
      expect(link).toHaveAttribute("href", "/environments/prod-id"),
    );
  });

  it("keeps an unresolved path reference in one route segment", async () => {
    mocks.read.mockRejectedValue({ status: 404, result: { error: "gone" } });
    renderApp(<EnvironmentLink id="app/prod" />);

    const link = await screen.findByRole("link", { name: "Unknown" });
    // Not `/environments/app/prod`, which no route matches.
    expect(link).toHaveAttribute("href", "/environments/app%2Fprod");
  });

  it("names a known path without a read", () => {
    renderApp(<EnvironmentLink id="prod-id" path="app/prod" />);

    expect(screen.getByRole("link", { name: "app/prod" })).toHaveAttribute(
      "href",
      "/environments/prod-id",
    );
    expect(mocks.read).not.toHaveBeenCalled();
  });
});

describe("ResourceLink", () => {
  const WARNING = "#EAB308";
  const GOOD = "#22C55E";
  const filesystem = (last_error?: string) =>
    ({ id: "fs-id", name: "configs", last_error }) as Types.FilesystemRecord;
  const iconColor = (name: string) =>
    screen
      .getByRole("link", { name })
      .querySelector("svg")
      ?.getAttribute("stroke");

  it("warns on a filesystem whose sync is failing", () => {
    renderApp(
      <ResourceLink
        type="Filesystem"
        id="fs-id"
        resource={filesystem("Failed to reach repository")}
      />,
    );
    expect(iconColor("configs")).toBe(WARNING);
  });

  it("reads the encryption keys only for a secret's key", async () => {
    mocks.read.mockResolvedValue([
      { id: "k1", name: "key", initialized: false },
    ]);
    renderApp(
      <>
        <ResourceLink type="Filesystem" id="fs-id" resource={filesystem()} />
        <ResourceLink
          type="User"
          id="user-id"
          resource={{ id: "user-id", username: "max", enabled: true } as never}
        />
      </>,
    );
    expect(iconColor("configs")).toBe(GOOD);
    expect(mocks.read).not.toHaveBeenCalled();

    renderApp(
      <ResourceLink
        type="Secret"
        id="secret-id"
        resource={
          { id: "secret-id", name: "TOKEN", encryption_key: "k1" } as never
        }
      />,
    );
    await waitFor(() => expect(iconColor("TOKEN")).toBe("#EF0044"));
    expect(mocks.read).toHaveBeenCalledWith("ListEncryptionKeys", { limit: 0 });
  });

  it("shows a synced filesystem as good", () => {
    renderApp(
      <ResourceLink type="Filesystem" id="fs-id" resource={filesystem()} />,
    );
    expect(iconColor("configs")).toBe(GOOD);
  });

  it("does not take environments", () => {
    // Environments read with `{ environment }`, not ResourceLink's
    // `{ id }`: they link through EnvironmentLink. Type-checked
    // (`npm run typecheck`); rendering it would read with `{ id }`.
    const element = (
      // @ts-expect-error `Environment` is not a ResourceType.
      <ResourceLink type="Environment" id="prod-id" />
    );
    expect(element.props.type).toBe("Environment");
  });
});
