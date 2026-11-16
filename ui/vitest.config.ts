import { defineConfig, mergeConfig } from "vitest/config";
import { viteConfig } from "./vite.config.ts";

// Reuses the vite config (the `@` alias, react plugin, dedupe) so the
// tests resolve modules exactly as the app does.
export default defineConfig((env) =>
  mergeConfig(
    viteConfig(env),
    defineConfig({
      test: {
        environment: "jsdom",
        // The app's tests, and the config's and the package's own
        // (in node).
        include: [
          "src/**/*.test.{ts,tsx}",
          "src/**/test.{ts,tsx}",
          "vite.config.test.ts",
          "package.test.ts",
        ],
        setupFiles: ["./src/test/setup.ts"],
        css: false,
        // Node >= 22 exposes its own (file-backed, and without
        // `--localstorage-file` non-functional) `localStorage` global,
        // which would shadow jsdom's in the workers.
        execArgv: ["--no-experimental-webstorage"],
        // mogh_ui is ESM for a bundler only: its dist uses extensionless
        // directory imports (`export * from "./auth"`) and imports
        // `.module.scss`, which Node's native ESM loader rejects when vitest
        // externalizes the package from node_modules. Inline it so Vite
        // resolves it instead.
        server: { deps: { inline: ["mogh_ui"] } },
      },
    }),
  ),
);
