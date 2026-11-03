import { Page } from "mogh_ui";
import { LogsTable, NARROWED_TRAIL } from "@/components/logs-table";
import { useMyAccess } from "@/lib/access";
import { useSetTitle } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";

export default function LogsPage() {
  useSetTitle("Logs");
  // A non-admin's trail is narrowed (ListLogs): say so on the page.
  const access = useMyAccess();
  return (
    <Page
      title="Logs"
      icon={ICONS.Log}
      description={access.loaded && !access.admin ? NARROWED_TRAIL : undefined}
    >
      <LogsTable tableKey="logs-table-v2" urlFilters />
    </Page>
  );
}
