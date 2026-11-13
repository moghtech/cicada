import {
  InfoRow,
  Section,
  TrustedIssuerPage,
  useTrustedIssuers,
} from "mogh_ui";
import { Types } from "cicada_client";
import { useParams } from "react-router-dom";
import { notifications } from "@mantine/notifications";
import LogsSection from "@/components/logs-table";
import NotFound from "@/components/not-found";
import ResourceLink from "@/components/resource-link";
import RotateEnvelopeButton from "@/components/rotate-envelope";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { settingsPath } from "@/lib/settings";
import AdminOnly from "@/pages/access/admin-only";

/** One trusted issuer (workload identity), managed over the auth
 * api. The page is mogh_ui's; cicada mounts it, gates it like the
 * Login tab it is reached from, suggests its groups for the rules,
 * and lists the issuer's audit logs (its workloads' logins, first
 * of all) below its configuration. */
export default function TrustedIssuer() {
  const { trustedIssuer } = useParams() as { trustedIssuer: string };
  return (
    <AdminOnly what="trusted issuers">
      <IssuerPage id={trustedIssuer} />
    </AdminOnly>
  );
}

/** The route takes the auth id the page is keyed by (the tables
 * link with it), or the Cicada id the audit log names a stored
 * issuer by (`issuer_…`, the log targets link with it), which its
 * record translates. */
function IssuerPage({ id }: { id: string }) {
  // Behind the page's gate: never requested for anyone but an
  // admin.
  const { data: groups } = useRead("ListGroups", { limit: 0 });
  // Admin only, like the page (and ListLoginProviders): the records
  // carry the issuers' configuration.
  const { data: records } = useRead("ListTrustedIssuers", {});
  const record = records?.find(
    (record) => record.id === id || record.issuer_id === id,
  );
  // The auth api's listing (the page's own query) names the
  // issuers from the Core config, which have no record.
  const { data: issuers } = useTrustedIssuers();
  const name =
    record?.issuer.name ??
    issuers?.find((item) => item.issuer.id === id)?.issuer.name;
  useSetTitle(name ? `${name} | Trusted Issuer` : "Trusted Issuer");
  // Until the records are in, a stored issuer would pass for one
  // without a record (and lock its logs by name).
  if (!records) return null;
  if (id.startsWith("issuer_") && !record) return <NotFound />;
  // A rule makes no admin: Core refuses `admin: true` (400), so the
  // switch is not offered.
  return (
    <TrustedIssuerPage
      id={record?.issuer_id ?? id}
      backTo={settingsPath("login")}
      groupOptions={groups?.map((group) => group.name) ?? []}
      ruleAdmin={false}
    >
      {record && <StoredReviewerCredential record={record} />}
      <IssuerLogs recordId={record?.id} name={name} />
    </TrustedIssuerPage>
  );
}

/** The stored TokenReview reviewer credential: the encryption key
 * it rests under (the app key), and its envelope rotation, like the
 * file and secret pages offer. Admin only, like the page. */
function StoredReviewerCredential({
  record,
}: {
  record: Types.TrustedIssuerRecord;
}) {
  const inv = useInvalidate();
  const { mutate: rotateEnvelope, isPending } = useWrite(
    "RotateTrustedIssuerEnvelopeKey",
    {
      onSuccess: () => {
        inv(["ListTrustedIssuers"]);
        notifications.show({
          message: "Rotated the reviewer credential's envelope.",
          color: "green",
        });
      },
    },
  );
  if (!record.secret_set) return null;
  return (
    <Section
      title="Reviewer Credential"
      icon={<ICONS.EncryptionKey size="1.2rem" />}
      description="The stored reviewer credential and the encryption key it rests under."
    >
      <InfoRow label="Encryption Key" align="center">
        {record.encryption_key && (
          <ResourceLink type="EncryptionKey" id={record.encryption_key} />
        )}
        <RotateEnvelopeButton
          target="reviewer credential"
          onRotate={() => rotateEnvelope({ id: record.id })}
          loading={isPending}
        />
      </InfoRow>
    </Section>
  );
}

const DESCRIPTION =
  "Logins of this issuer's workloads, and the requests that changed it.";

/** A stored issuer's logs are keyed by its record. One from the
 * Core config has no record: its logins are recorded by its name. */
function IssuerLogs({ recordId, name }: { recordId?: string; name?: string }) {
  if (recordId) {
    return (
      <LogsSection lock={{ target: recordId }} description={DESCRIPTION} />
    );
  }
  if (!name) return null;
  return (
    <LogsSection
      lock={{
        targetName: name,
        targetKind: Types.LogTargetKind.TrustedIssuer,
      }}
      description={DESCRIPTION}
    />
  );
}
