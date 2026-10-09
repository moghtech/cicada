import { installDomShims, renderApp } from "@/test/render";
import { screen } from "@testing-library/react";
import { Types } from "cicada_client";
import { Folder } from "lucide-react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { Ranking } from "./home";

vi.mock("mogh_auth_client", async (importOriginal) => ({
  // The real module (isTokenRefusal, ...), with a fake store.
  ...(await importOriginal<typeof import("mogh_auth_client")>()),
  LOGIN_TOKENS: (await import("@/test/login-tokens")).fakeLoginTokens(),
}));

beforeAll(installDomShims);

describe("Ranking", () => {
  it("shows a purged resource as deleted, without a link", () => {
    // GetActivity names a purged filesystem `null` (serde's None).
    const purged = {
      id: "fs-gone",
      name: null,
      reads: 3,
      writes: 0,
      errors: 0,
    } as unknown as Types.ResourceActivity;
    renderApp(
      <Ranking
        title="Most accessed filesystems"
        icon={Folder}
        empty=""
        rows={[
          {
            key: purged.id,
            name: purged.name,
            path: `/filesystems/${purged.id}`,
            value: 3,
            errors: 0,
          },
        ]}
      />,
    );
    expect(screen.getByText("Deleted")).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
});
