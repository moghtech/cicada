import path from "path";
import { defineConfig, loadEnv, type ConfigEnv, type UserConfig } from "vite";
import react from "@vitejs/plugin-react";
import { releaseDate } from "mogh_supporter/vite";
import packageJson from "./package.json" with { type: "json" };

/**
 * The config for a command and mode (`vite`: development, `vite
 * build`: production, vitest: test), reading the env files of `dir`.
 *
 * `.env.development` (the dev server's Core, `VITE_CICADA_HOST`, and
 * `ALLOWED_HOSTS`) applies to the dev server only: Vite reads the
 * files of the mode itself, and the dev server's `ALLOWED_HOSTS` is
 * taken from them here without putting anything into `process.env`.
 * (Loaded into `process.env` for every command, the dev file's
 * `VITE_*` values reached production builds too: Vite exposes any
 * `VITE_*` process variable, so a build from a dev checkout called the
 * developer's Core instead of its own origin.)
 *
 * `pkg` is the package.json whose `releaseDate` the build takes: the
 * app's own (a test hands another).
 */
export function viteConfig(
  { mode }: ConfigEnv,
  dir: string = import.meta.dirname,
  pkg: Parameters<typeof releaseDate>[0]["packageJson"] = packageJson,
): UserConfig {
  const env = loadEnv(mode, dir, "");
  return {
    plugins: [react()],
    define: {
      // The release date the supporter badge compares keys with, never
      // the clock: the `releaseDate` of package.json, bumped with the
      // version, so a rebuild keeps it. A production build fails
      // without one, the dev server and the tests fall back to today.
      __RELEASE_DATE__: JSON.stringify(releaseDate({ mode, packageJson: pkg })),
    },
    envDir: dir,
    server: {
      allowedHosts: env.ALLOWED_HOSTS?.split(","),
      port: 3220,
    },
    resolve: {
      alias: [
        { find: "@", replacement: path.resolve(import.meta.dirname, "./src") },
        // monaco-editor >= 0.53 has an exports map ("./*.js": "./esm/vs/*.js"),
        // so legacy deep imports like "monaco-editor/esm/vs/..." no longer
        // resolve. monaco-worker-manager (used by monaco-yaml's worker) still
        // imports the legacy path; rewrite it to the exports-map form.
        {
          find: /^monaco-editor\/esm\/vs\/(.*)$/,
          replacement: "monaco-editor/$1",
        },
      ],
      // One copy of each package the app shares with mogh_ui,
      // mogh_supporter, mogh_auth_client and cicada_client, also while
      // they are linked (`file:`, npm link), whose own node_modules would
      // otherwise serve their imports (vite.config.test.ts checks the
      // list against their manifests). mogh_auth_client matters most:
      // its `LOGIN_TOKENS` store keeps this tab's current login in
      // memory, so the app, cicada_client and mogh_ui have to share one.
      dedupe: [
        "@mantine/core",
        "@mantine/form",
        "@mantine/hooks",
        "@mantine/notifications",
        "@monaco-editor/react",
        "@tanstack/react-table",
        "@tanstack/react-query",
        "lucide-react",
        "mogh_auth_client",
        "mogh_supporter",
        "monaco-editor",
        "monaco-yaml",
        "prettier",
        "react",
        "react-dom",
        "react-router-dom",
      ],
    },
    optimizeDeps: {
      // mogh_ui ships ESM source for a bundler (`.module.scss`, Monaco's
      // `?worker` imports, extensionless relative imports), which the dep
      // optimizer can't prebundle: Vite serves it as source.
      exclude: ["mogh_ui", "mogh_supporter"],
      // path-browserify is a CJS dep of monaco-yaml's yaml.worker. Vite's dep
      // scanner doesn't traverse `?worker` graphs, so without this it gets
      // served raw ("module is not defined" inside the worker). Force it
      // through prebundling to get CJS -> ESM interop.
      // @mantine/form and @tanstack/react-table are runtime-imported only via
      // the excluded mogh_ui (app src imports of react-table are type-only,
      // which the scanner erases), so they get served raw and their
      // nested CJS deps (fast-deep-equal, use-sync-external-store) break with
      // "does not provide an export named ...". Prebundling the packages
      // inlines those CJS deps with proper interop.
      include: ["path-browserify", "@mantine/form", "@tanstack/react-table"],
    },
    build: {
      // The only chunks above the default 500 kB warning limit are
      // monaco-editor's core (~2.7 MB) and prettier's typescript parser
      // (~900 kB). Both are already async (mogh_ui lazy-loads the editor
      // implementation, so they only download when an editor mounts), and
      // neither can be split further (each is one static import graph).
      // Raise the limit above them so the warning still catches an eager
      // chunk regression instead of firing on every build.
      chunkSizeWarningLimit: 2800,
      rolldownOptions: {
        output: {
          // Split stable vendor code out of the main chunk so app-code
          // changes don't invalidate the browser cache for react/mantine.
          codeSplitting: {
            groups: [
              {
                name: "react",
                test: /node_modules[\\/](react|react-dom|scheduler|react-router)[\\/]/,
              },
              {
                name: "mantine",
                test: /node_modules[\\/](@mantine|@floating-ui|react-transition-group|react-remove-scroll)[\\/]/,
              },
              {
                name: "tanstack",
                test: /node_modules[\\/]@tanstack[\\/]/,
              },
            ],
          },
        },
      },
    },
    css: {
      preprocessorOptions: {
        scss: {
          additionalData: '@use "mogh_ui/theme.scss" as theme;',
        },
      },
    },
  };
}

// https://vitejs.dev/config/
export default defineConfig((env) => viteConfig(env));
