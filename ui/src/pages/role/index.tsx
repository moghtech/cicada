import CapabilityPicker from "@/components/capability-picker";
import ConfirmDelete from "@/components/confirm-delete";
import InlineCode from "@/components/inline-code";
import LogsSection from "@/components/logs-table";
import { RoleBadges, usePolicyCatalog } from "@/components/policy-grants";
import ResourceLink from "@/components/resource-link";
import { holds, useInvalidateMyAccess, useMyAccess } from "@/lib/access";
import { inCatalogOrder, roleModified } from "@/lib/capabilities";
import { useDraft } from "@/lib/drafts";
import { useInvalidate, useRead, useSetTitle, useWrite } from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { roleNameError } from "@/lib/names";
import { Badge, Group, Loader, Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  ConfigItem,
  ConfirmModal,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
} from "mogh_ui";
import { useMemo } from "react";
import { useNavigate, useParams } from "react-router-dom";

/** "A policy grants" / "2 policies grant": how the sentences about
 * the policies granting a role start. */
const policiesGrant = (count: number) =>
  count === 1 ? "A policy grants" : `${count} policies grant`;

export default function RolePage() {
  const { role: _role } = useParams() as { role: string };
  const inv = useInvalidate();
  const invAccess = useInvalidateMyAccess();
  const nav = useNavigate();

  // By id, or a built-in role by its name.
  const { data: role, isPending } = useRead("GetRole", { id: _role });

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  const [update, setUpdate] = useDraft<Partial<Types.RoleEntity>>(
    role && `role-v1:${role.id}`,
    {},
  );
  const access = useMyAccess();
  const canUpdate = holds(access, "role:update");
  const canDelete = holds(access, "role:delete");
  const catalog = usePolicyCatalog();

  useSetTitle(role ? role.name + " | Role" : undefined);

  /** A role edit changes what the policies granting it grant: their
   * effective capabilities, and the access of their groups (the
   * client's own among them). */
  const invalidateGrants = () => {
    inv(["ListRoles"], ["GetRole"], ["ListPolicies"], ["GetPolicy"]);
    invAccess();
  };

  const { mutateAsync: updateRole } = useWrite("UpdateRole", {
    onSuccess: () => {
      invalidateGrants();
      notifications.show({ message: "Role updated.", color: "green" });
    },
  });

  const { mutateAsync: resetRole, isPending: resetPending } = useWrite(
    "ResetRole",
    {
      onSuccess: () => {
        invalidateGrants();
        // The draft edited the definition the reset brings back.
        setUpdate({});
        notifications.show({
          message: "Role reset to its built-in definition.",
          color: "green",
        });
      },
    },
  );

  const { mutateAsync: deleteRole, isPending: deletePending } = useWrite(
    "DeleteRole",
    {
      onSuccess: () => {
        notifications.show({ message: "Role deleted.", color: "green" });
        inv(["ListRoles"]);
        nav("/roles");
      },
      // A policy granting the role since it loaded (409, naming
      // the policies): the page learns which.
      onError: () => inv(["GetRole"], ["ListRoles"]),
    },
  );

  const granting = role?.policies.length ?? 0;
  // What the client holds matters once a policy grants the role:
  // Core refuses an edit adding what the client does not hold (on
  // each granting policy's scopes). A role no policy grants grants
  // nothing, so every capability is offered.
  const offered = useMemo(
    () => (granting ? catalog : { ...catalog, held: () => true }),
    [catalog, granting],
  );

  return (
    <PageGuard
      isPending={isPending}
      error={!role ? "404: No role found" : undefined}
    >
      {role && (
        <EntityPage backTo="/roles">
          <EntityHeader
            name={role.name}
            state={role.builtin ? "Built-in Role" : "Custom Role"}
            status={new Date(role.created_at).toLocaleString()}
            icon={ICONS.Role}
            intent={roleModified(role) ? "Warning" : "Good"}
            // Policies grant a built-in role by its name: it keeps it.
            onRename={
              canUpdate && !role.builtin
                ? async (name) => {
                    const error = roleNameError(name, catalog.roles, role.id);
                    if (error) {
                      notifications.show({ message: error, color: "red" });
                      throw new Error(error);
                    }
                    await updateRole({ id: role.id, name: name.trim() });
                  }
                : undefined
            }
            action={
              role.builtin
                ? roleModified(role) &&
                  canUpdate && (
                    <ResetRole
                      role={role}
                      onConfirm={() => resetRole({ id: role.id })}
                      loading={resetPending}
                    />
                  )
                : canDelete && (
                    <ConfirmDelete
                      entityType="Role"
                      name={role.name}
                      note="This cannot be undone."
                      onConfirm={async () => deleteRole({ id: role.id })}
                      loading={deletePending}
                      // Core refuses it while a policy grants it (409).
                      disabled={granting > 0}
                      iconOnly
                    />
                  )
            }
          />

          <Group gap="sm">
            <RoleBadges role={role} withBuiltin />
            {role.includes.length > 0 && (
              <Group gap="xs">
                <Text c="dimmed" fz="sm">
                  Builds on
                </Text>
                {role.includes.map((name) => (
                  // GetRole takes a built-in role's name.
                  <ResourceLink
                    key={name}
                    type="Role"
                    id={name}
                    resource={{ name }}
                  />
                ))}
              </Group>
            )}
          </Group>
          <Text c="dimmed">
            {role.builtin
              ? role.auto_update
                ? "Built into Cicada, which keeps it at its built-in definition. That definition can change between releases. Editing the role stops this until it is reset."
                : "Built into Cicada, and edited: Cicada no longer keeps it at its built-in definition. Reset it to bring back the built-in description and capabilities."
              : "A custom role. Policies grant it by its id, so a rename changes nothing they grant."}
          </Text>
          {!role.builtin && canDelete && granting > 0 && (
            <Text c="dimmed" fz="sm">
              {`${policiesGrant(granting)} this role, so it cannot be deleted. Remove it from ${granting === 1 ? "the policy" : "them"} first.`}
            </Text>
          )}

          <Section
            title="Policies"
            icon={<ICONS.Policy size="1.2rem" />}
            description="The policies granting this role. Each grants its capabilities over the policy's own scopes, so editing the role changes what they grant."
          >
            <RolePolicies ids={role.policies} />
          </Section>

          <Config
            title="Config"
            icon={<ICONS.Config size="1.2rem" />}
            original={role}
            update={update}
            setUpdate={setUpdate}
            // The request's fields alone: the name is the header's.
            onSave={async () => {
              await updateRole({
                id: role.id,
                description: update.description,
                capabilities: update.capabilities,
              });
            }}
            disabled={!canUpdate}
            groups={{
              "": [
                {
                  label: "Description",
                  labelHidden: true,
                  fields: {
                    description: { description: "What the role is for." },
                  },
                },
                {
                  label: "Capabilities",
                  labelHidden: true,
                  fields: {
                    capabilities: (capabilities, set) => (
                      <ConfigItem
                        label="Capabilities"
                        description={
                          "The capabilities the role holds. A policy granting the role grants them over its scopes. Write does not imply read." +
                          (granting
                            ? ` ${policiesGrant(granting)} the role, so you can add only what you hold.`
                            : "")
                        }
                      >
                        <CapabilityPicker
                          value={capabilities}
                          onChange={(capabilities) =>
                            set({
                              capabilities: inCatalogOrder(
                                capabilities,
                                catalog.capabilities,
                              ),
                            })
                          }
                          // A role holds capabilities alone, never
                          // other roles.
                          roles={[]}
                          catalog={offered}
                          disabled={!canUpdate}
                        />
                      </ConfigItem>
                    ),
                  },
                },
              ],
            }}
          />

          <LogsSection lock={{ target: role.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}

/**
 * Reset a modified built-in role to its built-in definition, after
 * a confirm: what it brings back, and what that does to the
 * policies granting it.
 */
function ResetRole({
  role,
  onConfirm,
  loading,
}: {
  role: Types.RoleEntity;
  onConfirm: () => Promise<unknown>;
  loading: boolean;
}) {
  const granting = role.policies.length;
  return (
    <ConfirmModal
      title={
        <>
          Reset role <b>{role.name}</b>
        </>
      }
      icon={<ICONS.Reset size="1rem" />}
      onConfirm={onConfirm}
      loading={loading}
      additional={
        <Text>
          The role gets its built-in description and capabilities back. Cicada
          then keeps it at its built-in definition again.
          {granting > 0 &&
            (granting === 1
              ? " The policy granting it grants the built-in capabilities from then on."
              : ` The ${granting} policies granting it grant the built-in capabilities from then on.`)}
        </Text>
      }
    >
      Reset
    </ConfirmModal>
  );
}

/**
 * The policies granting a role, linked by name for a client holding
 * `policy:read`, by id otherwise (their names take it).
 */
function RolePolicies({ ids }: { ids: string[] }) {
  const readable = holds(useMyAccess(), "policy:read");
  // The listing the user page's access table shares.
  const { data: policies, isPending } = useRead(
    "ListPolicies",
    { limit: 0 },
    { enabled: readable && ids.length > 0 },
  );
  const byId = useMemo(
    () => new Map(policies?.map((policy) => [policy.id, policy])),
    [policies],
  );
  if (!ids.length) {
    return <Text c="dimmed">No policy grants this role.</Text>;
  }
  if (!readable) {
    return (
      <Stack gap="xs">
        <Group gap="xs">
          {ids.map((id) => (
            <InlineCode key={id}>{id}</InlineCode>
          ))}
        </Group>
        <Text c="dimmed" fz="sm">
          Their names take policy:read.
        </Text>
      </Stack>
    );
  }
  if (isPending) return <Loader size="sm" />;
  return (
    <Group gap="lg">
      {ids.map((id) => {
        const policy = byId.get(id);
        return (
          <Group key={id} gap="xs" wrap="nowrap">
            {/* One listed since: fetched by id. */}
            <ResourceLink type="Policy" id={id} resource={policy} />
            {policy && !policy.enabled && (
              <Badge variant="light" color="gray" size="sm" tt="none">
                Disabled
              </Badge>
            )}
          </Group>
        );
      })}
    </Group>
  );
}
