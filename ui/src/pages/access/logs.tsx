import { Page } from "mogh_ui";
import { LogsTable } from "@/components/logs-table";
import { useSetTitle } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";

export default function LogsPage() {
  useSetTitle("Logs");
  return (
    <Page title="Logs" icon={ICONS.Log}>
      <LogsTable tableKey="logs-table-v2" urlFilters />
    </Page>
  );
}
