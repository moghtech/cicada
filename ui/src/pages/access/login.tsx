import { LoginProvidersTable, Page, TrustedIssuersTable } from "mogh_ui";
import { Types } from "cicada_client";
import LogsSection from "@/components/logs-table";
import SuperAdminOnly from "./super-admin-only";
import { useSetTitle } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";

/** How users and workloads log in: the external login providers
 * (OIDC / Github / Google) and the trusted issuers, managed over
 * the auth api, and the audit trail of the logins themselves. The
 * tables are mogh_ui's: the providers and issuers from the Core
 * config are listed read only, the stored ones can be edited. A
 * stored provider's client secret is an app secret: it rests under
 * the app key (no per-provider choice), listed on the key's page. */
export default function LoginPage() {
  useSetTitle("Login");
  return (
    <Page title="Login" icon={ICONS.LoginProvider}>
      {/* The auth api's listings (and Cicada's ListLoginProviders /
          ListTrustedIssuers behind their pages) are super admin only. */}
      <SuperAdminOnly what="login providers and trusted issuers">
        <LoginProvidersTable
          link={(id) => `/login-providers/${id}`}
          withBorder
        />
        <TrustedIssuersTable
          link={(id) => `/trusted-issuers/${id}`}
          withBorder
        />
      </SuperAdminOnly>
      {/* The logs are every admin's, like the Logs page. */}
      <LogsSection
        lock={{ operation: Types.LogOperation.Login }}
        title="Logins"
        // Vault's AppRole login (`VaultAppRoleLogin`) is a login too,
        // recorded against the api key it used; its token's renew and
        // revoke are on the Logs page (`VaultRenewApiToken`,
        // `VaultRevokeApiToken`).
        description="Who logged in, from which ip, and through which login provider or trusted issuer, or with which api key (Vault AppRole logins)."
        withBorder
      />
    </Page>
  );
}
