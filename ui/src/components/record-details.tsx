import { InfoRow } from "mogh_ui";
import { ICONS } from "@/lib/icons";
import { Badge, Button, Text } from "@mantine/core";
import { ReactNode } from "react";

/** The Active / Archived badge of an archivable record. */
export function ArchivedBadge({ archived }: { archived: boolean }) {
  return archived ? (
    <Badge color="orange" variant="light">
      Archived
    </Badge>
  ) : (
    <Badge color="green.8" variant="light">
      Active
    </Badge>
  );
}

/** The restore action of an archived record. */
export function RestoreButton({
  onClick,
  loading,
  disabled,
}: {
  onClick: () => void;
  loading: boolean;
  /** A rule refuses the viewer the restore (the caller says why). */
  disabled?: boolean;
}) {
  return (
    <Button
      leftSection={<ICONS.Restore size="1rem" />}
      onClick={onClick}
      loading={loading}
      disabled={disabled}
      variant="light"
    >
      Restore
    </Button>
  );
}

/**
 * The Status row of an archivable record's details: the badge,
 * then the restore button while archived (`canRestore`), or the
 * given actions (test, refresh) while active.
 */
export function ArchiveStatusRow({
  archived,
  canRestore,
  onRestore,
  restorePending,
  actions,
}: {
  archived: boolean;
  /** The viewer may restore the record. */
  canRestore: boolean;
  onRestore: () => void;
  restorePending: boolean;
  /** Rendered next to the badge while the record is active (the
   * caller leaves out what the viewer may not do). */
  actions?: ReactNode;
}) {
  return (
    <InfoRow label="Status" align="center">
      <ArchivedBadge archived={archived} />
      {archived
        ? canRestore && (
            <RestoreButton onClick={onRestore} loading={restorePending} />
          )
        : actions}
    </InfoRow>
  );
}

/**
 * Where a provider's write-only credential lives: encrypted on
 * the database, in files on the Core host, nowhere with a workload
 * identity (`identity`: its token file path), or nowhere at all.
 */
export function CredentialRow({
  credentialSet,
  paths,
  identity,
  none = "None set",
}: {
  credentialSet: boolean;
  /** The credential file paths on the Core host, unset ones included. */
  paths: (string | null | undefined)[];
  /** The workload identity token file path, when the provider
   * authenticates with one (it then holds no credential). */
  identity?: string | null;
  /** Shown when none is set. */
  none?: string;
}) {
  const files = paths.filter((path): path is string => !!path);
  return (
    <InfoRow label="Credential">
      {credentialSet ? (
        "Encrypted on database"
      ) : identity ? (
        `Workload identity: ${identity}`
      ) : files.length ? (
        `${files.length === 1 ? "File" : "Files"} on the Core host: ${files.join(", ")}`
      ) : (
        <Text c="dimmed" span>
          {none}
        </Text>
      )}
    </InfoRow>
  );
}

/**
 * The Archived At (while archived) / Created At / Updated At rows
 * closing a record's details.
 */
export function TimestampRows({
  record,
}: {
  record: {
    archived?: string | null;
    created_at: string;
    updated_at: string;
  };
}) {
  return (
    <>
      {record.archived && (
        <InfoRow label="Archived At">
          {new Date(record.archived).toLocaleString()}
        </InfoRow>
      )}
      <InfoRow label="Created At">
        {new Date(record.created_at).toLocaleString()}
      </InfoRow>
      <InfoRow label="Updated At">
        {new Date(record.updated_at).toLocaleString()}
      </InfoRow>
    </>
  );
}
