// @vitest-environment node
// The license id the ui's package and image name is the workspace's
// (Cargo.toml): `GPL-3.0-or-later`, not the deprecated `GPL-3.0`,
// which license scanners read as "GPL 3.0 only".
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string) =>
  readFileSync(new URL(path, import.meta.url), "utf8");

describe("the ui's package", () => {
  it("names the workspace's license", () => {
    const license = read("../Cargo.toml").match(/^license = "(.+)"$/m)?.[1];
    expect(license).toBe("GPL-3.0-or-later");

    expect(JSON.parse(read("package.json")).license).toBe(license);
    const lock = JSON.parse(read("package-lock.json"));
    expect(lock.packages[""].license).toBe(license);

    const labels = [
      ...read("Dockerfile").matchAll(
        /^LABEL org\.opencontainers\.image\.licenses="(.+)"$/gm,
      ),
    ].map((m) => m[1]);
    expect(labels).toEqual([license]);
  });

  // The TS client, linked from the workspace (`file:../client/ts`),
  // has a license of its own: applications embed it.
  it("links the TS client under the client's license", () => {
    const license = JSON.parse(read("../client/ts/package.json")).license;
    expect(license).toBe("MPL-2.0");

    const lock = JSON.parse(read("package-lock.json"));
    expect(lock.packages["../client/ts"].license).toBe(license);
  });
});
