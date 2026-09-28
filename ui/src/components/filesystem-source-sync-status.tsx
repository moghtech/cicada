import { Badge, Tooltip } from "@mantine/core";
import { Types } from "cicada_client";

/** Sync status of one source: the synced commit (or a Cicada
 * source's sync stamp, short) and time, or the last sync error. */
export default function FilesystemSourceSyncStatus({
  source,
}: {
  source: Pick<
    Types.FilesystemRecord,
    "synced_commit" | "last_sync" | "last_error"
  >;
}) {
  if (source.last_error) {
    return (
      <Tooltip label={source.last_error} multiline maw={400}>
        <Badge color="Critical" variant="light">
          Sync Error
        </Badge>
      </Tooltip>
    );
  }
  if (source.synced_commit) {
    return (
      <Tooltip
        label={
          "Synced: " +
          (source.last_sync
            ? new Date(source.last_sync).toLocaleString()
            : "Never")
        }
      >
        <Badge color="Good" variant="light">
          {source.synced_commit.slice(0, 8)}
        </Badge>
      </Tooltip>
    );
  }
  return (
    <Badge color="gray" variant="light">
      Not Synced
    </Badge>
  );
}
