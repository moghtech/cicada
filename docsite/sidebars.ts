import type { SidebarsConfig } from "@docusaurus/plugin-content-docs";

const sidebars: SidebarsConfig = {
  docs: [
    "intro",
    {
      type: "category",
      label: "Setup",
      link: {
        type: "doc",
        id: "setup/index",
      },
      items: [
        "setup/connect-devices",
        "setup/application-loader",
        "setup/advanced",
        "setup/backup",
      ],
    },
    "secrets",
    "filesystems",
    "templates",
    "mounts",
    "access-control",
    "encryption",
    "checkpoints",
    "audit-logs",
    {
      type: "category",
      label: "Ecosystem",
      link: {
        type: "doc",
        id: "ecosystem/index",
      },
      items: [
        "ecosystem/api",
        "ecosystem/vault-api",
        "ecosystem/terraform",
        "ecosystem/development",
      ],
    },
  ],
};

export default sidebars;
