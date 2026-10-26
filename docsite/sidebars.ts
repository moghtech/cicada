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
        "setup/authentication",
        "setup/connect-devices",
        "setup/advanced",
        "setup/backup",
      ],
    },
    "environments",
    "filesystems",
    "encryption",
    "providers",
    "templates",
    "mounts",
    "systemd",
    "kubernetes",
    "application-loader",
    "checkpoints",
    {
      type: "category",
      label: "Access Control",
      link: {
        type: "doc",
        id: "access-control/index",
      },
      items: ["access-control/roles-and-capabilities"],
    },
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
