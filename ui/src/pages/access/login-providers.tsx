import { LoginProvidersTable, TrustedIssuersTable } from "mogh_ui";
import SuperAdminOnly from "./super-admin-only";
import { useRead } from "@/lib/hooks";

/** The external login providers (OIDC / Github / Google) users can
 * log in with, managed over the auth api. The table is mogh_ui's:
 * the providers from the Core config are listed read only, the
 * stored ones can be edited. Their client secrets are encrypted
 * under an encryption key; which one shows on the key's page. */
export default function LoginProvidersPage() {
  return (
    <SuperAdminOnly what="login providers">
      <LoginProvidersTable link={(id) => `/login-providers/${id}`} withBorder />
      <IssuersTable />
    </SuperAdminOnly>
  );
}

function IssuersTable() {
  // Admin only, like the tab: never requested for anyone else.
  const { data: groups } = useRead("ListGroups", { limit: 0 });
  return (
    <TrustedIssuersTable
      link={(id) => `/trusted-issuers/${id}`}
      groupOptions={groups?.map((group) => group.name) ?? []}
      withBorder
    />
  );
}
