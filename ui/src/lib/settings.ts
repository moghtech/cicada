import { mayOpen, type MyAccess, type PageRequirement } from "@/lib/access";
import { ICONS } from "@/lib/icons";
import type { LucideIcon } from "lucide-react";

/** The Settings page's tabs, in order. Each has its own url
 * (`/settings/<view>`) and shows to the clients holding what its
 * listing takes, as a page of its own would. */
export const SETTINGS_TABS = [
  {
    view: "providers",
    label: "Providers",
    icon: ICONS.Provider,
    requires: "provider:list",
  },
  {
    view: "login",
    label: "Login",
    icon: ICONS.LoginProvider,
    requires: "admin",
  },
  {
    view: "supporter",
    label: "Supporter",
    icon: ICONS.Supporter,
    requires: "admin",
  },
] as const satisfies {
  view: string;
  label: string;
  icon: LucideIcon;
  requires: PageRequirement;
}[];

export type SettingsTab = (typeof SETTINGS_TABS)[number];
export type SettingsView = SettingsTab["view"];

/** The url of a Settings tab. */
export const settingsPath = (view: SettingsView) => `/settings/${view}`;

/** The Settings tabs the client may open, in order. None: the
 * Settings page 404s, and the sidebar and the search leave it out. */
export function openSettingsTabs(access: MyAccess): SettingsTab[] {
  return SETTINGS_TABS.filter((tab) => mayOpen(access, tab.requires));
}
