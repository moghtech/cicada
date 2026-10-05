import { Text } from "@mantine/core";
import { Heart } from "lucide-react";
import { Page, SupporterKeyConfig } from "mogh_ui";
import { useSetTitle, useUser } from "@/lib/hooks";

/** The Mogh supporter key of this Core, which shows the badge in the
 * topbar. Set here by super admins over the supporter api and kept
 * on the database under the app key: it is no config setting. */
export default function SupporterPage() {
  useSetTitle("Supporter");
  const superAdmin = useUser().data?.super_admin ?? false;
  return (
    <Page title="Supporter" icon={Heart}>
      {superAdmin ? (
        <SupporterKeyConfig withBorder />
      ) : (
        <Text c="dimmed">Only super admins can manage the supporter key.</Text>
      )}
    </Page>
  );
}
