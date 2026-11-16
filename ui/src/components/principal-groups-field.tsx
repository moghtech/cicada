import GroupMultiSelector from "@/components/group-multi-selector";
import { groupsRequired, managedGroups, useMyAccess } from "@/lib/access";
import type { PrincipalGroupsCapability } from "@/lib/principal-groups";
import { ConfigItem } from "mogh_ui";

/**
 * The groups of a principal (a user, device or onboarding key) in its
 * page's Config: offered only among the groups `capability` manages
 * (Core refuses a principal outside them), and saying when the client
 * may not leave it of no group ([refuseNoGroups] refuses the save).
 */
export default function PrincipalGroupsField({
  capability,
  value,
  onChange,
  disabled,
  description,
}: {
  capability: PrincipalGroupsCapability;
  value: string[];
  onChange: (groups: string[]) => void;
  disabled: boolean;
  description: string;
}) {
  const access = useMyAccess();
  return (
    <ConfigItem label="Groups" description={description}>
      <GroupMultiSelector
        value={value}
        onChange={onChange}
        w={{ base: "100%", sm: "400" }}
        disabled={disabled}
        within={managedGroups(access, capability)}
        error={
          !disabled && !value.length
            ? groupsRequired(access, capability)
            : undefined
        }
      />
    </ConfigItem>
  );
}
