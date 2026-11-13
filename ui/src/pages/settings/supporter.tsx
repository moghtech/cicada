import { SupporterKeyConfig } from "mogh_ui";
import { useSetTitle } from "@/lib/hooks";

/** The Supporter tab of the Settings page: the Mogh supporter key of
 * this Core, which shows the badge in the topbar. Set here by admins
 * over the supporter api (the tab is an admin's, the Settings page's
 * gate) and kept on the database under the app key: it is no config
 * setting. */
export default function SettingsSupporter() {
  useSetTitle("Supporter");
  return <SupporterKeyConfig withBorder />;
}
