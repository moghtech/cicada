import { TabbedPage } from "mogh_ui";
import NotFound from "@/components/not-found";
import { useUser } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import UsersPage from "./users";
import DevicesPage from "./devices";
import OnboardingKeysPage from "./onboarding-keys";
import PoliciesPage from "./policies";
import LogsPage from "./logs";
import LoginProvidersPage from "./login-providers";

type Tab =
  | "Login"
  | "Users"
  | "Devices"
  | "Onboarding"
  | "Policies"
  | "Logs";

export default function AccessTabs() {
  // Every tab lists admin-only resources: the sidebar hides the
  // link, and a typed url gets the 404 rather than five 403s
  // behind empty tables.
  const isAdmin = useUser().data?.admin ?? false;
  if (!isAdmin) return <NotFound />;
  return (
    <TabbedPage<Tab>
      storageKey="devices-tab-v1"
      tabs={[
        {
          tab: "Login",
          icon: ICONS.LoginProvider,
          content: LoginProvidersPage,
        },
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
