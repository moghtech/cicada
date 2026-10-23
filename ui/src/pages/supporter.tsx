import { Heart } from "lucide-react";
import { Page, SupporterKeyConfig } from "mogh_ui";
import { useSetTitle } from "@/lib/hooks";

/** The Mogh supporter key of this Core, which shows the badge in the
 * topbar. Set here by admins over the supporter api (the page is an
 * admin's, the router's gate) and kept on the database under the
 * app key: it is no config setting. */
export default function SupporterPage() {
  useSetTitle("Supporter");
  return (
    <Page title="Supporter" icon={Heart}>
      <SupporterKeyConfig withBorder />
    </Page>
  );
}
