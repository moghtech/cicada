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
        "setup/advanced",
        "setup/backup",
      ],
    },
    "filesystems",
    "secrets",
    "templates",
    "mounts",
    "access-control",
    "encryption",
    "checkpoints",
    {
      type: "category",
      label: "Ecosystem",
      link: {
        type: "doc",
        id: "ecosystem/index",
      },
      items: [
        "ecosystem/api",
        "ecosystem/terraform",
        "ecosystem/development",
      ],
    },
  ],
};

export default sidebars;
