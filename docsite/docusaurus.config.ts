import { themes as prismThemes, type PrismTheme } from "prism-react-renderer";
import type { Config } from "@docusaurus/types";
import type * as Preset from "@docusaurus/preset-classic";

import dotenv from "dotenv";
dotenv.config();

/** A Prism theme on another background color. */
const onBackground = (
  theme: PrismTheme,
  backgroundColor: string,
): PrismTheme => ({
  ...theme,
  plain: { ...theme.plain, backgroundColor },
});

const config: Config = {
  title: "Cicada",
  tagline: "Secure configuration distribution",
  favicon: "img/favicon.ico",

  // Set the production url of your site here
  url: process.env.DOCSITE_URL || "https://docs.mogh.tech",
  // Set the /<baseUrl>/ pathname under which your site is served
  // For GitHub pages deployment, it is often '/<projectName>/'
  baseUrl: process.env.DOCSITE_BASE_URL || "/cicada/",

  // GitHub pages deployment config.
  // If you aren't using GitHub pages, you don't need these.
  organizationName: "moghtech", // Usually your GitHub org/user name.
  projectName: "cicada", // Usually your repo name.
  trailingSlash: false,
  deploymentBranch: "gh-pages-docs",

  onBrokenLinks: "throw",
  onBrokenAnchors: "throw",

  markdown: {
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: "warn",
    },
  },

  // Even if you don't use internationalization, you can use this field to set
  // useful metadata like html lang. For example, if your site is Chinese, you
  // may want to replace "en" with "zh-Hans".
  i18n: {
    defaultLocale: "en",
    locales: ["en"],
  },

  presets: [
    [
      "classic",
      {
        docs: {
          sidebarPath: "./sidebars.ts",
          sidebarCollapsible: true,
          editUrl: "https://github.com/moghtech/cicada/tree/main/docsite",
        },
        blog: false,
        theme: {
          customCss: "./src/css/custom.css",
        },
      } satisfies Preset.Options,
    ],
  ],

  clientModules: ["./src/clientModules/themeBfcache.ts"],

  plugins: [
    // Mermaid imports only `select` from "d3", and relies on the d3 index
    // also loading d3-transition, which adds `selection.transition()`.
    // d3 7.9.2 is flagged `sideEffects: false`, so webpack skips its index
    // (and d3-transition with it), and moving the mouse off a flowchart node
    // throws "tooltipElem.transition is not a function".
    // Keeping the index's side effects loads d3-transition again.
    function d3TransitionSideEffects() {
      return {
        name: "d3-transition-side-effects",
        configureWebpack() {
          return {
            module: {
              rules: [
                {
                  test: /[\\/]node_modules[\\/]d3[\\/]/,
                  sideEffects: true,
                },
              ],
            },
          };
        },
      };
    },
  ],

  themes: [
    "@docusaurus/theme-mermaid",
    [
      "@easyops-cn/docusaurus-search-local",
      {
        hashed: true,
        indexBlog: false,
        searchBarShortcutHint: false,
      },
    ],
  ],

  themeConfig: {
    image: "img/mogh-512x512.png",
    colorMode: {
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: "CICADA",
      hideOnScroll: true,
      logo: {
        alt: "CICADA",
        src: "img/mogh-512x512.png",
        width: "32px",
      },
      items: [
        {
          // src/theme/NavbarItem/ComponentTypes.tsx
          type: "custom-supporterBadge",
          position: "left",
          label: "Mogh Technologies",
          logo: "img/mogh-512x512.png",
          href:
            (process.env.MOGH_TECH_URL || "https://mogh.tech") + "/supporter",
        },
        {
          type: "docSidebar",
          sidebarId: "docs",
          position: "left",
          label: "Docs",
        },
        {
          href: "https://docs.rs/cicada_client/latest/cicada_client",
          label: "Docs.rs",
          position: "right",
        },
        {
          href: "https://github.com/moghtech/cicada",
          label: "GitHub",
          position: "right",
        },
        {
          href: process.env.MOGH_TECH_URL || "https://mogh.tech",
          label: "Mogh Tech",
          position: "right",
        },
      ],
    },
    footer: {
      links: [
        {
          title: "Docs",
          items: [
            { label: "Getting Started", to: "/docs/intro" },
            { label: "Setup", to: "/docs/setup" },
            { label: "Secrets", to: "/docs/environments" },
          ],
        },
        {
          title: "Ecosystem",
          items: [
            { label: "API", to: "/docs/integrations/api" },
            { label: "Terraform", to: "/docs/integrations/terraform" },
            { label: "Development", to: "/docs/development" },
          ],
        },
        {
          title: "Project",
          items: [
            {
              label: "Mogh Tech",
              href: process.env.MOGH_TECH_URL || "https://mogh.tech",
            },
            { label: "GitHub", href: "https://github.com/moghtech/cicada" },
          ],
        },
      ],
      copyright: "© 2026 Mogh Technologies Inc. Licensed under GPL-3.0-or-later",
    },
    prism: {
      // Code blocks sit on the surface color of src/css/custom.css.
      theme: onBackground(prismThemes.oneLight, "#f1f2f3"),
      darkTheme: onBackground(prismThemes.oneDark, "#212328"),
      additionalLanguages: [
        "bash",
        "yaml",
        "toml",
        "rust",
        "json",
        "nginx",
        "hcl",
        "ini",
      ],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
