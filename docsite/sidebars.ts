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
    "templates",
    "encryption",
    "providers",
    "checkpoints",
    {
      type: "category",
      label: "Delivery",
      link: {
        type: "doc",
        id: "delivery/index",
      },
      items: [
        "delivery/mounts",
        "delivery/change-hooks",
        "delivery/application-loader",
        "delivery/systemd",
        "delivery/kubernetes",
        "delivery/swarm",
      ],
    },
    {
      type: "category",
      label: "Access Control",
      link: {
        type: "doc",
        id: "access-control/index",
      },
      items: [
        "access-control/roles-and-capabilities",
        "access-control/audit-logs",
      ],
    },
    {
      type: "category",
      label: "Integrations",
      link: {
        type: "doc",
        id: "integrations/index",
      },
      items: [
        "integrations/api",
        "integrations/vault-api",
        "integrations/terraform",
      ],
    },
    "development",
  ],
};

export default sidebars;
