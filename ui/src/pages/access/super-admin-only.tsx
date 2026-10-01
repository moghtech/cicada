import { Text } from "@mantine/core";
import { ReactNode } from "react";
import { useUser } from "@/lib/hooks";

/** The auth api behind the Login page's provider and issuer tables
 * (and their pages) takes a super admin: a login provider (through
 * its admin groups) or an issuer rule can mint admins. Other
 * admins see why instead of a table of 403s. */
export default function SuperAdminOnly({
  what,
  children,
}: {
  what: string;
  children: ReactNode;
}) {
  const superAdmin = useUser().data?.super_admin ?? false;
  if (!superAdmin) {
    return (
      <Text c="dimmed">
        Only super admins can manage {what}: they decide who becomes an admin.
      </Text>
    );
  }
  return children;
}
