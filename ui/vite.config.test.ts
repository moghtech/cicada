// @vitest-environment node
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

  // mogh_ui, mogh_supporter, mogh_auth_client and cicada_client may be
  // linked (`file:`, npm link): their imports then resolve from their
  // own node_modules unless the package is deduped. Two copies of react,
  // Mantine or react-query break the hooks and contexts, two of
  // mogh_auth_client split the store of the current login.
  it("dedupes every package the app shares with a linked package", () => {
    const config = viteConfig({ command: "build", mode: "production" }, dir);
    const dedupe = new Set(config.resolve?.dedupe);
    const app = new Set([
      ...Object.keys(packageJson.dependencies),
      ...Object.keys(packageJson.devDependencies),
    ]);
    const missing: string[] = [];
    for (const linked of [
      "mogh_ui",
      "mogh_supporter",
      "mogh_auth_client",
      "cicada_client",
    ]) {
      const manifest: {
        dependencies?: Record<string, string>;
        peerDependencies?: Record<string, string>;
        peerDependenciesMeta?: Record<string, { optional?: boolean }>;
      } = JSON.parse(
        readFileSync(
          path.join(
            import.meta.dirname,
            "node_modules",
            linked,
            "package.json",
          ),
          "utf8",
        ),
      );
      const shared = [
        ...Object.keys(manifest.dependencies ?? {}),
        // sass / sass-embedded: optional peers the build itself runs
        // (scss), never bundled.
        ...Object.keys(manifest.peerDependencies ?? {}).filter(
          (name) => !manifest.peerDependenciesMeta?.[name]?.optional,
        ),
      ].filter((name) => app.has(name));
      for (const name of shared) {
        if (!dedupe.has(name)) missing.push(`${name} (of ${linked})`);
      }
    }
    expect(missing).toEqual([]);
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

/**
 * Core serves the app under a Content-Security-Policy by default
 * (Cicada's `content_security_policy`: `default-src 'self'`, no
 * `'unsafe-inline'` scripts, `object-src 'none'`, `base-uri 'self'`).
 * The page the build starts from must load nothing the policy refuses:
 * an inline script or event handler, or anything from another origin.
 */
describe("index.html under the default Content-Security-Policy", () => {
  const html = readFileSync(
    path.join(import.meta.dirname, "index.html"),
    "utf8",
  );

  it("inlines no script and no event handler", () => {
    const scripts = [
      ...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g),
    ];
    expect(scripts.length).toBeGreaterThan(0);
    for (const [, attributes, body] of scripts) {
      expect(attributes).toMatch(/\bsrc="\//);
      expect(body.trim()).toBe("");
    }
    expect(html).not.toMatch(/\son[a-z]+\s*=/i);
  });

  it("loads everything from its own origin", () => {
    for (const [, url] of html.matchAll(/\b(?:src|href)="([^"]*)"/g)) {
      expect(url).toMatch(/^\/(?![/\\])/);
    }
    expect(html).not.toMatch(/<(?:base|object|embed|iframe)\b/i);
  });
});
