import { TabbedPage } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import FilesystemProvidersPage from "./filesystem-providers";
import SecretProvidersPage from "./secret-providers";

type Tab = "File Providers" | "Secret Providers";

export default function ProvidersTabs() {
  return (
    <TabbedPage<Tab>
      storageKey="providers-tab-v1"
      tabs={[
        {
          tab: "File Providers",
          icon: ICONS.FilesystemProvider,
          content: FilesystemProvidersPage,
        },
        {
          tab: "Secret Providers",
          icon: ICONS.SecretProvider,
          content: SecretProvidersPage,
        },
      ]}
      color="orange"
    />
  );
}
