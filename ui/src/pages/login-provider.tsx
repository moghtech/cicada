import {
  InfoRow,
  LoginProviderPage,
  Section,
  useExternalLoginProviders,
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
  const { data: records } = useRead("ListLoginProviders", {});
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
  // Until the records are in, a stored provider would pass for one
  // from the config (and lock its logs by name).
  if (!records) return null;
  if (id.startsWith("loginprov_") && !record) return <NotFound />;
  // A provider makes no admin: Core refuses admin groups (400), so
  // the field is not offered.
  return (
    <LoginProviderPage
      id={record?.provider_id ?? id}
      backTo={settingsPath("login")}
      adminGroups={false}
    >
      {record && <StoredClientSecret record={record} />}
      <ProviderLogs recordId={record?.id} name={name} />
    </LoginProviderPage>
  );
}

/** The stored client secret: the encryption key it rests under (the
 * app key), and its envelope rotation, like the file and secret
 * pages offer. Admin only, like the page. */
function StoredClientSecret({ record }: { record: Types.LoginProviderRecord }) {
  const inv = useInvalidate();
  const { mutate: rotateEnvelope, isPending } = useWrite(
    "RotateLoginProviderEnvelopeKey",
    {
      onSuccess: () => {
        inv(["ListLoginProviders"]);
        notifications.show({
          message: "Rotated the client secret's envelope.",
          color: "green",
        });
      },
    },
  );
  if (!record.secret_set) return null;
  return (
    <Section
      title="Client Secret"
      icon={<ICONS.EncryptionKey size="1.2rem" />}
      description="The stored client secret and the encryption key it rests under."
    >
      <InfoRow label="Encryption Key" align="center">
        {record.encryption_key && (
          <ResourceLink type="EncryptionKey" id={record.encryption_key} />
        )}
        <RotateEnvelopeButton
          target="client secret"
          onRotate={() => rotateEnvelope({ id: record.id })}
          loading={isPending}
        />
      </InfoRow>
    </Section>
  );
}

const DESCRIPTION =
  "Logins through this provider, and the requests that changed it.";

/** A stored provider's logs are keyed by its record. One from the
 * Core config has no record: its logins are recorded by its name. */
function ProviderLogs({
  recordId,
  name,
}: {
  recordId?: string;
  name?: string;
}) {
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
        targetKind: Types.LogTargetKind.LoginProvider,
      }}
      description={DESCRIPTION}
    />
  );
}
