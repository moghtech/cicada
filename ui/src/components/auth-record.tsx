import LogsSection from "@/components/logs-table";
import NotFound from "@/components/not-found";
import ResourceLink from "@/components/resource-link";
import RotateEnvelopeButton from "@/components/rotate-envelope";
import { requestErrorMessage, useInvalidate, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { Alert, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import { InfoRow, Section } from "mogh_ui";
import type { ReactNode } from "react";

/*
 * The pieces the login provider and trusted issuer pages share: both
 * mount mogh_ui's page for an auth record, find Cicada's own record of
 * it (by the auth id, or by the Cicada id the audit log names it by),
 * show its stored secret with its envelope rotation, and list its
 * logs.
 */

/**
 * Renders `children` once the records (`ListLoginProviders` /
 * `ListTrustedIssuers`) are in: nothing while they load (a stored one
 * would pass for one from the Core config meanwhile, and lock its logs
 * by name), the read's failure when it failed, and 404 for a Cicada id
 * (`prefix`) no record holds.
 */
export function StoredRecordGate({
  records,
  error,
  id,
  prefix,
  found,
  children,
}: {
  records: unknown[] | undefined;
  error: unknown;
  /** The id of the route. */
  id: string;
  /** The Cicada ids' prefix (`loginprov_`, `issuer_`). */
  prefix: string;
  /** Whether a record holds `id`. */
  found: boolean;
  children: ReactNode;
}) {
  if (!records) {
    return error ? (
      <Alert color="red" title="Failed to read the stored records">
        <Text style={{ whiteSpace: "pre-wrap" }}>
          {requestErrorMessage(error, "The read failed.")}
        </Text>
      </Alert>
    ) : null;
  }
  if (id.startsWith(prefix) && !found) return <NotFound />;
  return children;
}

/** The stored secret of a record (a login provider's client secret,
 * a trusted issuer's reviewer credential): the encryption key it
 * rests under (the app key), and its envelope rotation, like the file
 * and secret pages offer. Admin only, like the pages. */
export function StoredSecretSection({
  record,
  rotate,
  invalidate,
  title,
  noun,
}: {
  record: { id: string; secret_set?: boolean; encryption_key?: string };
  rotate: "RotateLoginProviderEnvelopeKey" | "RotateTrustedIssuerEnvelopeKey";
  /** The records' listing, read again after the rotation. */
  invalidate: "ListLoginProviders" | "ListTrustedIssuers";
  /** The section's title, eg. "Client Secret". */
  title: string;
  /** The secret in a sentence, eg. "client secret". */
  noun: string;
}) {
  const inv = useInvalidate();
  const { mutate: rotateEnvelope, isPending } = useWrite(rotate, {
    onSuccess: () => {
      inv([invalidate]);
      notifications.show({
        message: `Rotated the ${noun}'s envelope.`,
        color: "green",
      });
    },
  });
  if (!record.secret_set) return null;
  return (
    <Section
      title={title}
      icon={<ICONS.EncryptionKey size="1.2rem" />}
      description={`The stored ${noun} and the encryption key it rests under.`}
    >
      <InfoRow label="Encryption Key" align="center">
        {record.encryption_key && (
          <ResourceLink type="EncryptionKey" id={record.encryption_key} />
        )}
        <RotateEnvelopeButton
          target={noun}
          onRotate={() => rotateEnvelope({ id: record.id })}
          loading={isPending}
        />
      </InfoRow>
    </Section>
  );
}

/** A record's logs, keyed by the record. One from the Core config
 * has no record: its logins are recorded by its name (and `kind`). */
export function RecordLogs({
  recordId,
  name,
  kind,
  description,
}: {
  recordId?: string;
  name?: string;
  kind: Types.LogTargetKind;
  description: string;
}) {
  if (recordId) {
    return (
      <LogsSection lock={{ target: recordId }} description={description} />
    );
  }
  if (!name) return null;
  return (
    <LogsSection
      lock={{ targetName: name, targetKind: kind }}
      description={description}
    />
  );
}
