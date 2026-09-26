import { LoginProvidersTable, TrustedIssuersTable } from "mogh_ui";
import { Types } from "cicada_client";
import LogsSection from "@/components/logs-table";
import SuperAdminOnly from "./super-admin-only";
import { useRead } from "@/lib/hooks";

/** How users and workloads log in: the external login providers
 * (OIDC / Github / Google) and the trusted issuers, managed over
 * the auth api, and the audit trail of the logins themselves. The
 * tables are mogh_ui's: the providers and issuers from the Core
 * config are listed read only, the stored ones can be edited. A
 * stored provider's client secret is an app secret: it rests under
 * the app key (no per-provider choice), listed on the key's page. */
export default function LoginPage() {
  return (
    <>
      {/* The auth api's listings (and Cicada's ListLoginProviders /
          ListTrustedIssuers behind their pages) are super admin only. */}
      <SuperAdminOnly what="login providers and trusted issuers">
        <LoginProvidersTable
          link={(id) => `/login-providers/${id}`}
          withBorder
        />
        <IssuersTable />
      </SuperAdminOnly>
      {/* The logs are every admin's, like the Logs tab. */}
      <LogsSection
        lock={{ operation: Types.LogOperation.Login }}
        title="Logins"
        description="Every login, newest first: who logged in, from which ip, and through which login provider or trusted issuer (a password login names none). Filter by user, target kind, ip range or search within them. A provider's or issuer's page lists the logins through it alone."
        withBorder
      />
    </>
  );
}

function IssuersTable() {
  // Admin only, like the tab: never requested for anyone else.
  const { data: groups } = useRead("ListGroups", { limit: 0 });
  return (
    <TrustedIssuersTable
      link={(id) => `/trusted-issuers/${id}`}
      groupOptions={groups?.map((group) => group.name) ?? []}
      description="Machines exchange the token their platform issues them for a short lived Cicada token at POST /auth/token (or the Vault api's auth/jwt/login). The first enabled rule whose claims all match decides; each rule acts as its own user, with the rule's groups and admin flag. Issuers from the Core config are read only."
      withBorder
    />
  );
}
