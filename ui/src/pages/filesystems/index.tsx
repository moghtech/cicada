import { TabbedPage } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import FilesystemsPage from "./filesystems";
import FilesystemProvidersPage from "./providers";

type Tab = "Filesystems" | "Providers";

export default function FilesystemsTabs() {
  return (
    <TabbedPage<Tab>
      storageKey="filesystems-tab-v1"
      tabs={[
        {
          tab: "Filesystems",
          icon: ICONS.Filesystem,
          content: FilesystemsPage,
        },
        {
          tab: "Providers",
          icon: ICONS.FilesystemProvider,
          content: FilesystemProvidersPage,
        },
      ]}
      color="orange"
    />
  );
}
