// @vitest-environment node
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import packageJson from "./package.json";
import { viteConfig } from "./vite.config.ts";

describe("vite config", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(path.join(tmpdir(), "cicada-ui-env-"));
    // The README's dev setup.
    writeFileSync(
      path.join(dir, ".env.development"),
      "VITE_CICADA_HOST=http://localhost:9220\nALLOWED_HOSTS=dev.example\n",
    );
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("takes the dev server's settings from .env.development", () => {
    const config = viteConfig({ command: "serve", mode: "development" }, dir);
    expect(config.server?.allowedHosts).toEqual(["dev.example"]);
    expect(config.envDir).toBe(dir);
  });

  it("leaves the dev env file out of a production build", () => {
    const config = viteConfig({ command: "build", mode: "production" }, dir);
    expect(config.server?.allowedHosts).toBeUndefined();
    // Nothing reaches the process env, where Vite would pick up any
    // VITE_* variable for the bundle.
    expect(process.env.VITE_CICADA_HOST).toBeUndefined();
    expect(process.env.ALLOWED_HOSTS).toBeUndefined();
  });
});

describe("release date", () => {
  /** The date a build defines for the supporter badge. */
  const defined = (mode: string, pkg?: object) =>
    viteConfig({ command: "build", mode }, undefined, pkg).define
      ?.__RELEASE_DATE__;

  it("is a calendar date in package.json, set with the version", () => {
    expect(packageJson.releaseDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("is package.json's in every mode, never the day of the build", () => {
    for (const mode of ["production", "development", "test"]) {
      expect(defined(mode)).toBe(JSON.stringify(packageJson.releaseDate));
    }
  });

  it("fails a production build without one", () => {
    expect(() => defined("production", { name: "cicada_ui" })).toThrow(
      /No "releaseDate" in the package.json of cicada_ui/,
    );
    // The dev server and the tests fall back to today.
    expect(defined("development", { name: "cicada_ui" })).toBe(
      JSON.stringify(new Date().toISOString().slice(0, 10)),
    );
  });

  it("refuses a date which is no calendar date", () => {
    expect(() =>
      defined("development", { name: "cicada_ui", releaseDate: "2026-02-30" }),
    ).toThrow(/not a YYYY-MM-DD calendar date/);
  });
});
