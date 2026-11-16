import { groupsRequired, type MyAccess } from "@/lib/access";
import { notifications } from "@mantine/notifications";

/** The capability placing a principal (a user, device or onboarding
 * key) into groups. */
export type PrincipalGroupsCapability =
  "user:update" | "device:update" | "onboarding_key:update";

/**
 * Refuses leaving a principal of no group where Core would (403): a
 * principal of no group is reached only by `capability` on every
 * group ([groupsRequired]). Shows the refusal and answers true when
 * `groups` (the edit, undefined when the groups are not edited) is
 * refused: a Config's save then throws, which keeps the draft and the
 * field's error, and a list cell keeps the row's groups.
 */
export function refuseNoGroups(
  access: MyAccess,
  capability: PrincipalGroupsCapability,
  groups: string[] | undefined,
): boolean {
  if (!groups || groups.length > 0) return false;
  const refusal = groupsRequired(access, capability);
  if (!refusal) return false;
  notifications.show({ message: refusal, color: "red" });
  return true;
}
