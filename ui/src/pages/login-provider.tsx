import { LoginProviderPage, useExternalLoginProviders } from "mogh_ui";
import { Types } from "cicada_client";
import { useParams } from "react-router-dom";
import LogsSection from "@/components/logs-table";
import NotFound from "@/components/not-found";
import { useRead, useSetTitle } from "@/lib/hooks";
import SuperAdminOnly from "@/pages/access/super-admin-only";

/** One external login provider, managed over the auth api. The
 * page is mogh_ui's; cicada mounts it, gates it like the Login tab
 * it is reached from, and lists the provider's audit logs (the
 * logins through it, first of all) below its configuration. */
export default function LoginProvider() {
  const { loginProvider } = useParams() as { loginProvider: string };
  useSetTitle("Login Providers");
  return (
    <SuperAdminOnly what="login providers">
      <ProviderPage id={loginProvider} />
    </SuperAdminOnly>
  );
}

/** The route takes the auth id the page is keyed by (the tables
 * link with it), or the Cicada id the audit log names a stored
 * provider by (`loginprov_…`, the log targets link with it), which
 * its record translates. */
function ProviderPage({ id }: { id: string }) {
  const { data: records } = useRead("ListLoginProviders", {});
  const record = records?.find(
    (record) => record.id === id || record.provider_id === id,
  );
  const byRecordId = id.startsWith("loginprov_");
  if (byRecordId && !records) return null;
  if (byRecordId && !record) return <NotFound />;
  const providerId = record?.provider_id ?? id;
  return (
    <LoginProviderPage id={providerId} backTo="/access?tab=login">
      <ProviderLogs providerId={providerId} recordId={record?.id} />
    </LoginProviderPage>
  );
}

const DESCRIPTION =
  "Every login through this provider, newest first, next to the requests that changed it. Filter by operation, user, ip range or search within them.";

/** A stored provider's logs are keyed by its record. One from the
 * Core config has no record: its logins are recorded by its name,
 * which the auth api's listing knows. */
function ProviderLogs({
  providerId,
  recordId,
}: {
  providerId: string;
  recordId?: string;
}) {
  const { data: providers } = useExternalLoginProviders({
    enabled: !recordId,
  });
  if (recordId) {
    return (
      <LogsSection lock={{ target: recordId }} description={DESCRIPTION} />
    );
  }
  const name = providers?.find((item) => item.provider.id === providerId)
    ?.provider.name;
  if (!name) return null;
  return (
    <LogsSection
      lock={{
        targetName: name,
        targetKind: Types.LogTargetKind.LoginProvider,
      }}
      description={DESCRIPTION}
    />
  );
}
