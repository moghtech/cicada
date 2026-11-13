import { LoginProvidersTable, TrustedIssuersTable } from "mogh_ui";
import { Stack } from "@mantine/core";
import { Types } from "cicada_client";
import LogsSection from "@/components/logs-table";
import { useSetTitle } from "@/lib/hooks";

/** The Login tab of the Settings page. How users and workloads log
 * in: the external login providers (OIDC / Github / Google) and the
 * trusted issuers, managed over the auth api, and the audit trail of
 * the logins themselves. The tables are mogh_ui's: the providers and
 * issuers from the Core config are listed read only, the stored ones
 * can be edited. A stored provider's client secret is an app secret:
 * it rests under the app key (no per-provider choice), listed on the
 * key's page. The tab is an admin's (the Settings page's gate), as
 * are the auth api's listings (and Cicada's ListLoginProviders /
 * ListTrustedIssuers behind their pages). */
export default function SettingsLogin() {
  useSetTitle("Login");
  return (
    <Stack>
      <LoginProvidersTable link={(id) => `/login-providers/${id}`} withBorder />
      <TrustedIssuersTable
        link={(id) => `/trusted-issuers/${id}`}
        // A rule makes no admin (Core refuses one).
        ruleAdmin={false}
        withBorder
      />
      <LogsSection
        lock={{ operation: Types.LogOperation.Login }}
        title="Logins"
        // Vault's AppRole login (`VaultAppRoleLogin`) is a login too,
        // recorded against the api key it used; its token's renew and
        // revoke are on the Logs page (`VaultRenewApiToken`,
        // `VaultRevokeApiToken`).
        description="Every login, newest first."
        withBorder
      />
    </Stack>
  );
}
