import { TrustedIssuerPage } from "mogh_ui";
import { useParams } from "react-router-dom";
import { useRead, useSetTitle } from "@/lib/hooks";
import SuperAdminOnly from "@/pages/access/super-admin-only";

/** One trusted issuer (workload identity), managed over the auth
 * api. The page is mogh_ui's; cicada mounts it, gates it like the
 * Trusted Issuers tab it is reached from, and suggests its groups
 * for the rules. */
export default function TrustedIssuer() {
  const { trustedIssuer } = useParams() as { trustedIssuer: string };
  useSetTitle("Trusted Issuers");
  return (
    <SuperAdminOnly what="trusted issuers">
      <IssuerPage id={trustedIssuer} />
    </SuperAdminOnly>
  );
}

function IssuerPage({ id }: { id: string }) {
  // Admin only, like the page: never requested for anyone else.
  const { data: groups } = useRead("ListGroups", { limit: 0 });
  return (
    <TrustedIssuerPage
      id={id}
      backTo="/access?tab=trusted-issuers"
      groupOptions={groups?.map((group) => group.name) ?? []}
    />
  );
}
