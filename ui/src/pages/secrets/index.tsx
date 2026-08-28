import { TabbedPage } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import SecretsPage from "./secrets";
import SecretProvidersPage from "./providers";

type Tab = "Secrets" | "Providers";

export default function SecretsTabs() {
  return (
    <TabbedPage<Tab>
      storageKey="secrets-tab-v1"
      tabs={[
        {
          tab: "Secrets",
          icon: ICONS.Secret,
          content: SecretsPage,
        },
        {
          tab: "Providers",
          icon: ICONS.SecretProvider,
          content: SecretProvidersPage,
        },
      ]}
      color="orange"
    />
  );
}
