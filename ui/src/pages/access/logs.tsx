import { LogsTable } from "@/components/logs-table";
import { useSetTitle } from "@/lib/hooks";

export default function LogsPage() {
  useSetTitle("Logs");
  return <LogsTable tableKey="logs-table-v2" urlFilters />;
}
