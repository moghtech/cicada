import { LoginProviderPage, useExternalLoginProviders } from "mogh_ui";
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

/** One external login provider, managed over the auth api. The
 * page is mogh_ui's; cicada mounts it, gates it like the Login tab
 * it is reached from, and lists the provider's audit logs (the
 * logins through it, first of all) below its configuration. */
export default function LoginProvider() {
  const { loginProvider } = useParams() as { loginProvider: string };
  return (
    <AdminOnly what="login providers">
      <ProviderPage id={loginProvider} />
    </AdminOnly>
  );
}

/** The route takes the auth id the page is keyed by (the tables
 * link with it), or the Cicada id the audit log names a stored
 * provider by (`loginprov_…`, the log targets link with it), which
 * its record translates. */
function ProviderPage({ id }: { id: string }) {
  const { data: records, error } = useRead("ListLoginProviders", {});
  const record = records?.find(
    (record) => record.id === id || record.provider_id === id,
  );
  // The auth api's listing (the page's own query) names the
  // providers from the Core config, which have no record.
  const { data: providers } = useExternalLoginProviders();
  const name =
    record?.name ??
    providers?.find((item) => item.provider.id === id)?.provider.name;
  useSetTitle(name ? `${name} | Login Provider` : "Login Provider");
  // A provider makes no admin: Core refuses admin groups (400), so
  // the field is not offered.
  return (
    <StoredRecordGate
      records={records}
      error={error}
      id={id}
      prefix="loginprov_"
      found={!!record}
    >
      <LoginProviderPage
        id={record?.provider_id ?? id}
        backTo={settingsPath("login")}
        adminGroups={false}
      >
        {record && (
          <StoredSecretSection
            record={record}
            rotate="RotateLoginProviderEnvelopeKey"
            invalidate="ListLoginProviders"
            title="Client Secret"
            noun="client secret"
          />
        )}
        <RecordLogs
          recordId={record?.id}
          name={name}
          kind={Types.LogTargetKind.LoginProvider}
          description="Logins through this provider, and the requests that changed it."
        />
      </LoginProviderPage>
    </StoredRecordGate>
  );
}
