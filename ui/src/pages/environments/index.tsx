import { TabbedPage } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import EnvironmentsPage from "./environments";
import SecretProvidersPage from "./providers";

type Tab = "Environments" | "Providers";

export default function EnvironmentsTabs() {
  return (
    <TabbedPage<Tab>
      storageKey="environments-tab-v1"
      tabs={[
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
