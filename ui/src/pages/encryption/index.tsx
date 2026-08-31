import { TabbedPage } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import EncryptionKeysPage from "./keys";
import KeyProvidersPage from "./providers";

type Tab = "Keys" | "Providers";

export default function EncryptionTabs() {
  return (
    <TabbedPage<Tab>
      storageKey="encryption-tab-v1"
      tabs={[
        {
          tab: "Keys",
          icon: ICONS.EncryptionKey,
          content: EncryptionKeysPage,
        },
        {
          tab: "Providers",
          icon: ICONS.KeyProvider,
          content: KeyProvidersPage,
        },
      ]}
      color="orange"
    />
  );
}
