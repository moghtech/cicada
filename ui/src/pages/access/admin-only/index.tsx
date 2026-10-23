import { Text } from "@mantine/core";
import { ReactNode } from "react";
import { useMyAccess } from "@/lib/access";

/** The auth api behind the login provider and trusted issuer pages
 * takes an admin: a login provider or an issuer rule decides who
 * logs in, and the groups it maps grant the access of the policies
 * naming them. Anyone else opening such a page by its url sees why
 * instead of a page of 403s. */
export default function AdminOnly({
  what,
  children,
}: {
  what: string;
  children: ReactNode;
}) {
  const admin = useMyAccess().admin;
  if (!admin) {
    return (
      <Text c="dimmed">
        Only admins can manage {what}. They decide who logs in and which groups
        they join.
      </Text>
    );
  }
  return children;
}
