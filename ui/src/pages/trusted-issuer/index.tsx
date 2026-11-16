import {
  TrustedIssuerPage,
  useTrustedIssuers,
  type TokenReviewOptions,
} from "mogh_ui";
import { Types } from "cicada_client";
import { useParams } from "react-router-dom";
import {
  RecordLogs,
  StoredRecordGate,
  StoredSecretSection,
} from "@/components/auth-record";
import { useRead, useSetTitle } from "@/lib/hooks";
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

/** A TokenReview issuer may also be reviewed through a device: Core
 * hands the token to the device's periphery in the cluster, which
 * reviews it with its own service account (mogh_ui offers the field
 * only to an app which asks). */
const TOKEN_REVIEW: TokenReviewOptions = {
  device: true,
  deviceField: {
    label: "Review Device",
    description: "The device in the cluster that reviews the tokens.",
    placeholder: "dev_...",
  },
};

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
  const { data: records, error } = useRead("ListTrustedIssuers", {});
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
  // A rule makes no admin: Core refuses `admin: true` (400), so the
  // switch is not offered.
  return (
    <StoredRecordGate
      records={records}
      error={error}
      id={id}
      prefix="issuer_"
      found={!!record}
    >
      <TrustedIssuerPage
        id={record?.issuer_id ?? id}
        backTo={settingsPath("login")}
        groupOptions={groups?.map((group) => group.name) ?? []}
        ruleAdmin={false}
        tokenReview={TOKEN_REVIEW}
      >
        {record && (
          <StoredSecretSection
            record={record}
            rotate="RotateTrustedIssuerEnvelopeKey"
            invalidate="ListTrustedIssuers"
            title="Reviewer Credential"
            noun="reviewer credential"
          />
        )}
        <RecordLogs
          recordId={record?.id}
          name={name}
          kind={Types.LogTargetKind.TrustedIssuer}
          description="Logins of this issuer's workloads, and the requests that changed it."
        />
      </TrustedIssuerPage>
    </StoredRecordGate>
  );
}
