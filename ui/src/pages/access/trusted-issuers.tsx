import { TrustedIssuersTable } from "mogh_ui";
import { useRead } from "@/lib/hooks";
import SuperAdminOnly from "./super-admin-only";

/** Token issuers trusted for workload identity (CI jobs,
 * Kubernetes service accounts), managed over the auth api. Each
 * rule of an issuer acts as its own user with the rule's groups,
 * which the group options suggest. */
export default function TrustedIssuersPage() {
  return (
    <SuperAdminOnly what="trusted issuers">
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
      description="Machines exchange the token their platform issues them for a short lived Cicada token at POST /auth/token (or the Vault api's auth/jwt/login). The first enabled rule whose claims all match decides; each rule acts as its own user, with the rule's groups and admin flag. Issuers from the Core config are read only."
    />
  );
}
