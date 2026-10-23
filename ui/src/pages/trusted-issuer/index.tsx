import { TrustedIssuerPage, useTrustedIssuers } from "mogh_ui";
import { Types } from "cicada_client";
import { useParams } from "react-router-dom";
import LogsSection from "@/components/logs-table";
import NotFound from "@/components/not-found";
import { useRead, useSetTitle } from "@/lib/hooks";
import AdminOnly from "@/pages/access/admin-only";

/** One trusted issuer (workload identity), managed over the auth
 * api. The page is mogh_ui's; cicada mounts it, gates it like the
 * Login page it is reached from, suggests its groups for the rules,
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
      backTo="/logins"
      groupOptions={groups?.map((group) => group.name) ?? []}
      ruleAdmin={false}
    >
      <IssuerLogs recordId={record?.id} name={name} />
    </TrustedIssuerPage>
  );
}

const DESCRIPTION =
  "Every login of this issuer's workloads (each acts as the user of the rule its token matched), newest first, next to the requests that changed the issuer. Filter by operation, method, status, user, ip range or search within them.";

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
