import ConfirmDelete from "@/components/confirm-delete";
import { EffectiveAccessSection } from "@/components/effective-access";
import { GroupPoliciesSection } from "@/components/group-policies";
import CidrWhitelistInput from "@/components/cidr-whitelist-input";
import GroupMultiSelector from "@/components/group-multi-selector";
import LogsSection from "@/components/logs-table";
import {
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useUser,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import {
  groupsRequired,
  holds,
  managedGroups,
  manages,
  useMyAccess,
} from "@/lib/access";
import { Badge, Group, Text } from "@mantine/core";
import { useDraft } from "@/lib/drafts";
import { notifications } from "@mantine/notifications";
import { KeyRound } from "lucide-react";
import {
  Config,
  ConfigItem,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
} from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";

export default function UserPage() {
  const { user: _user } = useParams() as {
    user: string;
  };
  const inv = useInvalidate();
  const nav = useNavigate();

  const client = useUser().data;
  const access = useMyAccess();
  const { data: user, isPending } = useRead("GetUser", { id: _user });
  const impliedGroupAccess = useImpliedGroupAccess();

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  const [update, setUpdate] = useDraft(user && `user:${user.id}`, {});

  useSetTitle(user ? user.username + " | User" : undefined);

  const { mutateAsync: updateUser } = useWrite("UpdateUser", {
    onSuccess: () => {
      // Its groups and enabled state decide its effective access.
      inv(
        ["ListUsers"],
        ["GetUser"],
        ["ListGroups"],
        ["GetEffectiveAccess"],
        ["ExplainAccess"],
      );
      notifications.show({
        message: "User updated.",
        color: "green",
      });
    },
  });

  const { mutateAsync: deleteUser, isPending: deleteUserPending } = useWrite(
    "DeleteUser",
    {
      onSuccess: () => {
        notifications.show({
          message: "User deleted.",
          color: "green",
        });
        inv(["ListUsers"], ["ListGroups"]);
        nav("/users");
      },
    },
  );

  // The server side rules, mirrored so the controls read as they
  // behave: users cannot disable / demote / delete themselves, only
  // an admin can change the admin flag or edit or delete another
  // admin at all, and `user:update` / `user:delete` reach the users
  // without admin whose groups all fall within their managed groups.
  const isSelf = !!user && client?.id === user.id;
  const locked = !!user && !manages(access, "user:update", user);
  const deletable = !!user && !isSelf && manages(access, "user:delete", user);
  // Without user:update on every group, the user keeps a group: Core
  // refuses one of no group (403).
  const groupsRule = groupsRequired(access, "user:update", "a user");

  return (
    <PageGuard
      isPending={isPending}
      error={!user ? "404: No user found" : undefined}
    >
      {user && (
        <EntityPage backTo="/users">
          <EntityHeader
            name={user.username}
            state="User"
            status={new Date(user.created_at).toLocaleString()}
            icon={ICONS.User}
            intent={user.enabled ? "Good" : "Critical"}
            onRename={
              locked
                ? undefined
                : (username) => updateUser({ id: user.id, username })
            }
            action={
              holds(access, "user:delete") && (
                <ConfirmDelete
                  entityType="User"
                  name={user.username}
                  onConfirm={async () => deleteUser({ id: user.id })}
                  loading={deleteUserPending}
                  disabled={!deletable}
                  iconOnly
                />
              )
            }
          />

          <Section
            title="Login"
            icon={<KeyRound size="1.3rem" />}
            description={
              user.workload
                ? "This is the user of a workload identity rule. Workloads whose platform token matches the rule act as it through short lived tokens, it has no login of its own." +
                  (user.enabled
                    ? ""
                    : " It is disabled, as its rule or trusted issuer is: the rule's workloads have no API access, and the tokens they were issued are refused.")
                : user.enabled
                  ? "The login methods and two factor enrollment of this user. Users manage these on their profile page."
                  : "This user is disabled: they cannot log in and have no API access."
            }
          >
            {user.workload && (
              <Group gap="xs">
                <Badge variant="light" color="blue" tt="none">
                  Workload identity
                </Badge>
                <Badge variant="light" color="gray" tt="none">
                  Issuer {user.workload.issuer_id}
                </Badge>
                <Badge variant="light" color="gray" tt="none">
                  Rule {user.workload.rule_id}
                </Badge>
                {user.workload.last_subject && (
                  <Text c="dimmed" fz="sm">
                    Last used by {user.workload.last_subject}
                  </Text>
                )}
              </Group>
            )}
            <Group gap="xs" display={user.workload ? "none" : undefined}>
              <Badge
                variant="light"
                color={user.password ? "green" : "gray"}
                tt="none"
              >
                {user.password ? "Password set" : "No password"}
              </Badge>
              {user.external_logins.map((login) => (
                <Badge key={login.id} variant="light" color="blue" tt="none">
                  {login.kind}
                </Badge>
              ))}
              <Badge
                variant="light"
                color={user.passkey ? "green" : "gray"}
                tt="none"
              >
                {user.passkey ? "Passkey 2FA" : "No passkey"}
              </Badge>
              <Badge
                variant="light"
                color={user.totp ? "green" : "gray"}
                tt="none"
              >
                {user.totp ? "TOTP 2FA" : "No TOTP"}
              </Badge>
              {user.external_skip_2fa && (
                <Badge variant="light" color="yellow" tt="none">
                  External logins skip 2FA
                </Badge>
              )}
            </Group>
            {user.external_logins.length === 0 &&
              !user.password &&
              !user.workload && (
                <Text c="dimmed" fz="sm">
                  This user has no way to log in.
                </Text>
              )}
          </Section>

          <GroupPoliciesSection
            tableKey={`${user.id}-policy-table-v1`}
            groups={user.groups}
            entity="user"
            description={
              user.admin
                ? "This user is an admin with full access. The access their groups grant is listed for reference only."
                : undefined
            }
          />

          <EffectiveAccessSection principal={{ type: "User", id: user.id }} />

          <Config
            title="Config"
            icon={<ICONS.Config size="1.2rem" />}
            original={user}
            update={update}
            setUpdate={setUpdate}
            onSave={async () => {
              // Throwing keeps the draft (and the field's error).
              const { groups } = update as { groups?: string[] };
              if (groups?.length === 0 && groupsRule) {
                notifications.show({ message: groupsRule, color: "red" });
                throw new Error("No groups");
              }
              await updateUser({ id: user.id, ...update });
            }}
            disabled={locked}
            groups={{
              "": [
                {
                  label: "Enabled",
                  labelHidden: true,
                  fields: {
                    enabled: {
                      // Core refuses it for a workload user: the next
                      // save of its issuer would set it back.
                      description: user.workload
                        ? "A workload user is enabled and disabled with its workload identity rule and trusted issuer. Disable the rule to stop its workloads."
                        : "Disabled users cannot log in and have no API access." +
                          (isSelf ? " You cannot disable yourself." : ""),
                      disabled: isSelf || !!user.workload,
                    },
                  },
                },
                {
                  label: "Permissions",
                  labelHidden: true,
                  fields: {
                    admin: {
                      description:
                        "Admins hold every capability on everything, regardless of policies. Only admins manage other admins, the login providers and trusted issuers, paths on the Core host, the app key, the kms flag and the supporter key. The last enabled admin cannot be demoted, disabled or deleted." +
                        (isSelf
                          ? " You cannot change your own flag."
                          : access.admin
                            ? ""
                            : " Only an admin can change this.") +
                        (user.workload
                          ? " A workload user is never an admin."
                          : ""),
                      disabled: isSelf || !access.admin || !!user.workload,
                    },
                  },
                },
                {
                  label: "Groups",
                  labelHidden: true,
                  fields: {
                    groups: (groups, set) => (
                      <ConfigItem
                        label="Groups"
                        description={
                          user.workload
                            ? "The groups of a workload user are set by its workload identity rule, on the trusted issuer."
                            : "Add the user to a group to inherit its filesystem and secret access policies." +
                              (impliedGroupAccess.users
                                ? " A group also reads the environment and filesystem named like it, and uses the encryption key named like it through the WrapKey / UnwrapKey API."
                                : "")
                        }
                      >
                        <GroupMultiSelector
                          value={groups}
                          onChange={(groups) => set({ groups })}
                          w={{ base: "100%", sm: "400" }}
                          disabled={locked || !!user.workload}
                          // Only into groups the client manages: Core
                          // refuses a user outside them.
                          within={managedGroups(access, "user:update")}
                          error={
                            !locked && !groups.length ? groupsRule : undefined
                          }
                        />
                      </ConfigItem>
                    ),
                  },
                },
                {
                  label: "Source IPs",
                  labelHidden: true,
                  fields: {
                    cidr_whitelist: (cidr_whitelist, set) => (
                      <ConfigItem
                        label="Source IP whitelist"
                        description="CIDR ranges (10.0.0.0/8) or ips the user's logins and API calls are accepted from, on top of their api keys' own whitelists. Empty allows all ips."
                      >
                        <CidrWhitelistInput
                          value={cidr_whitelist}
                          onChange={(cidr_whitelist) => set({ cidr_whitelist })}
                          w={{ base: "100%", sm: "400" }}
                          disabled={locked}
                        />
                      </ConfigItem>
                    ),
                  },
                },
              ],
            }}
          />

          <LogsSection lock={{ actor: user.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}
