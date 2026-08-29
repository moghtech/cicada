import { TabbedPage } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import SecretsPage from "./secrets";
import EnvironmentsPage from "./environments";
import SecretProvidersPage from "./providers";

type Tab = "Secrets" | "Environments" | "Providers";

export default function SecretsTabs() {
  return (
    <TabbedPage<Tab>
      storageKey="secrets-tab-v2"
      tabs={[
        {
          tab: "Secrets",
          icon: ICONS.Secret,
          content: SecretsPage,
        },
        {
          tab: "Environments",
          icon: ICONS.Environment,
          content: EnvironmentsPage,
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
