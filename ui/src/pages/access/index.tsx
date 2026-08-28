import { TabbedPage } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import UsersPage from "./users";
import DevicesPage from "./devices";
import OnboardingKeysPage from "./onboarding-keys";
import PoliciesPage from "./policies";
import LogsPage from "./logs";

type Tab = "Users" | "Devices" | "Onboarding" | "Policies" | "Logs";

export default function AccessTabs() {
  return (
    <TabbedPage<Tab>
      storageKey="devices-tab-v1"
      tabs={[
        { tab: "Users", icon: ICONS.User, content: UsersPage },
        { tab: "Devices", icon: ICONS.Device, content: DevicesPage },
        {
          tab: "Onboarding",
          icon: ICONS.OnboardingKey,
          content: OnboardingKeysPage,
        },
        {
          tab: "Policies",
          icon: ICONS.Policy,
          content: PoliciesPage,
        },
        {
          tab: "Logs",
          icon: ICONS.Log,
          content: LogsPage,
        },
      ]}
      color="orange"
    />
  );
}
