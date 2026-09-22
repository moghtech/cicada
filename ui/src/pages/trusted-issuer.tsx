import { TrustedIssuerPage, useTrustedIssuers } from "mogh_ui";
import { Types } from "cicada_client";
import { useParams } from "react-router-dom";
import LogsSection from "@/components/logs-table";
import NotFound from "@/components/not-found";
import { useRead, useSetTitle } from "@/lib/hooks";
import SuperAdminOnly from "@/pages/access/super-admin-only";

/** One trusted issuer (workload identity), managed over the auth
 * api. The page is mogh_ui's; cicada mounts it, gates it like the
 * Login tab it is reached from, suggests its groups for the rules,
 * and lists the issuer's audit logs (its workloads' logins, first
 * of all) below its configuration. */
export default function TrustedIssuer() {
  const { trustedIssuer } = useParams() as { trustedIssuer: string };
  useSetTitle("Trusted Issuers");
  return (
    <SuperAdminOnly what="trusted issuers">
      <IssuerPage id={trustedIssuer} />
    </SuperAdminOnly>
  );
}

/** The route takes the auth id the page is keyed by (the tables
 * link with it), or the Cicada id the audit log names a stored
 * issuer by (`issuer_…`, the log targets link with it), which its
 * record translates. */
function IssuerPage({ id }: { id: string }) {
  // Admin only, like the page: never requested for anyone else.
  const { data: groups } = useRead("ListGroups", { limit: 0 });
  const { data: records } = useRead("ListTrustedIssuers", {});
  const record = records?.find(
    (record) => record.id === id || record.issuer_id === id,
  );
  const byRecordId = id.startsWith("issuer_");
  if (byRecordId && !records) return null;
  if (byRecordId && !record) return <NotFound />;
  const issuerId = record?.issuer_id ?? id;
  return (
    <TrustedIssuerPage
      id={issuerId}
      backTo="/access?tab=login"
      groupOptions={groups?.map((group) => group.name) ?? []}
    >
      <IssuerLogs issuerId={issuerId} recordId={record?.id} />
    </TrustedIssuerPage>
  );
}

const DESCRIPTION =
  "Every login of this issuer's workloads (each acts as the user of the rule its token matched), newest first, next to the requests that changed the issuer. Filter by operation, user, ip range or search within them.";

/** A stored issuer's logs are keyed by its record. One from the
 * Core config has no record: its logins are recorded by its name,
 * which the auth api's listing knows. */
function IssuerLogs({
  issuerId,
  recordId,
}: {
  issuerId: string;
  recordId?: string;
}) {
  const { data: issuers } = useTrustedIssuers({ enabled: !recordId });
  if (recordId) {
    return (
      <LogsSection lock={{ target: recordId }} description={DESCRIPTION} />
    );
  }
  const name = issuers?.find((item) => item.issuer.id === issuerId)?.issuer
    .name;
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
