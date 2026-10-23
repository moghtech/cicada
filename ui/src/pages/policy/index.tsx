import CapabilityPicker from "@/components/capability-picker";
import RolePicker from "@/components/role-picker";
import ConfirmDelete from "@/components/confirm-delete";
import {
  EffectiveCapabilities,
  grantRefusal,
  LackedGrantsAlert,
  PolicyGroupsPicker,
  policyRoleNames,
  policyScopeNames,
  SCOPE_DESCRIPTIONS,
  ScopePicker,
  scopeLabel,
  UnscopedAlert,
  useEnvironmentTree,
  usePolicyCatalog,
} from "@/components/policy-grants";
import {
  managedGroups,
  reachesPolicy,
  useInvalidateMyAccess,
  useMyAccess,
} from "@/lib/access";
import LogsSection from "@/components/logs-table";
import { PolicyMembersSection } from "@/components/policy-members";
import {
  impliedGroupAccessSubjects,
  useImpliedGroupAccess,
  useInvalidate,
  useRead,
  useSetTitle,
  useWrite,
} from "@/lib/hooks";
import { ICONS } from "@/lib/icons";
import { useDraft } from "@/lib/drafts";
import {
  isScopeAll,
  type PolicyGrants,
  policyGrantsState,
  policySubset,
  SCOPE_FIELDS,
  type ScopeField,
} from "@/lib/capabilities";
import { Stack, Text } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Types } from "cicada_client";
import {
  Config,
  type ConfigGroupArgs,
  ConfigItem,
  EntityHeader,
  EntityPage,
  PageGuard,
  Section,
} from "mogh_ui";
import { useNavigate, useParams } from "react-router-dom";

/** The fields deciding what a policy grants. */
const GRANT_FIELDS = ["roles", "capabilities", ...SCOPE_FIELDS] as const;

export default function PolicyPage() {
  const { policy: _policy } = useParams() as { policy: string };
  const inv = useInvalidate();
  const invAccess = useInvalidateMyAccess();
  const nav = useNavigate();

  const { data: policy, isPending } = useRead("GetPolicy", { id: _policy });

  // The user's unsaved edits, kept across reloads (`lib/drafts.ts`).
  // v2: the capability grants replaced the read / write flags.
  const [update, setUpdate] = useDraft<Partial<Types.PolicyRecord>>(
    policy && `policy-v2:${policy.id}`,
    {},
  );
  // Editing and deleting a policy take their capabilities, which
  // reach the policies whose groups all fall within their managed
  // groups (an admin's: every policy). Out of reach, the policy is
  // view only.
  const access = useMyAccess();
  const canUpdate = !!policy && reachesPolicy(access, "policy:update", policy);
  const canDelete = !!policy && reachesPolicy(access, "policy:delete", policy);
  // The groups an edit may give it: Core checks them after the
  // update too.
  const groupsWithin = managedGroups(access, "policy:update");

  useSetTitle(policy ? policy.name + " | Policy" : undefined);
  const impliedGroupAccess = useImpliedGroupAccess();
  const impliedSubjects = impliedGroupAccessSubjects(impliedGroupAccess);

  const { mutateAsync: updatePolicy } = useWrite("UpdatePolicy", {
    onSuccess: () => {
      // The roles list the policies granting them.
      inv(
        ["ListPolicies"],
        ["GetPolicy"],
        ["ListGroups"],
        ["ListRoles"],
        ["GetRole"],
      );
      invAccess();
      notifications.show({
        message: "Policy updated.",
        color: "green",
      });
    },
  });

  const { mutateAsync: deletePolicy, isPending: deletePending } = useWrite(
    "DeletePolicy",
    {
      onSuccess: () => {
        notifications.show({
          message: "Policy deleted.",
          color: "green",
        });
        inv(["ListPolicies"], ["ListGroups"], ["ListRoles"], ["GetRole"]);
        invAccess();
        nav("/policies");
      },
    },
  );

  const catalog = usePolicyCatalog();
  const tree = useEnvironmentTree();
  // The draft over the saved policy: the scopes the pickers call
  // for follow the draft roles and capabilities, not just the saved
  // ones.
  const grants: PolicyGrants = {
    roles: update.roles ?? policy?.roles ?? [],
    capabilities: update.capabilities ?? policy?.capabilities ?? [],
    ...(Object.fromEntries(
      SCOPE_FIELDS.map((field) => [
        field,
        update[field] ?? policy?.[field] ?? [],
      ]),
    ) as Record<ScopeField, string[]>),
  };
  const state = policyGrantsState(grants, catalog.roles, catalog.capabilities);
  // Whether the draft changes what the policy grants: the preview
  // then shows beside the saved grants.
  const grantsEdited = GRANT_FIELDS.some(
    (field) => update[field] !== undefined,
  );
  // Core lets a client grant only what it holds, where it holds it:
  // an update counts what it adds over the saved policy, or all of
  // it once it adds a group or enables the policy. The pickers offer
  // what fits, and the rest holds the save.
  const subset = policySubset(
    access,
    {
      ...grants,
      enabled: update.enabled ?? policy?.enabled ?? false,
      groups: update.groups ?? policy?.groups ?? [],
      granted: state.granted,
    },
    policy,
    catalog.capabilities,
    tree,
  );
  const refusal = grantRefusal(catalog, subset);
  // The saved entries by name, for the pickers and the subset
  // alert: a subtree entry reads `<path>/*`.
  const scopeNames = policy && policyScopeNames(policy);

  /** A scope list's group: shown while it is in use or holds
   * something. */
  const scopeGroup = (
    field: ScopeField,
  ): ConfigGroupArgs<Types.PolicyRecord> => ({
    label: scopeLabel(field),
    labelHidden: true,
    hidden: !state.shown[field],
    fields: {
      [field]: (
        scope: string[],
        set: (value: Partial<Types.PolicyRecord>) => void,
      ) => (
        <ConfigItem
          label={scopeLabel(field)}
          description={SCOPE_DESCRIPTIONS[field]}
        >
          <ScopePicker
            field={field}
            value={scope}
            onChange={(scope) => set({ [field]: scope })}
            labelled={false}
            // Unknown until the catalogs are in (never, without
            // role:read).
            unused={catalog.loaded && !state.inUse[field]}
            disabled={!canUpdate}
            subset={subset}
            names={scopeNames}
          />
        </ConfigItem>
      ),
    } as ConfigGroupArgs<Types.PolicyRecord>["fields"],
  });

  return (
    <PageGuard
      isPending={isPending}
      error={!policy ? "404: No policy found" : undefined}
    >
      {policy && (
        <EntityPage backTo="/policies">
          <EntityHeader
            name={policy.name}
            state="Policy"
            status={new Date(policy.created_at).toLocaleString()}
            icon={ICONS.Policy}
            intent={policy.enabled ? "Good" : "Critical"}
            onRename={
              canUpdate
                ? (name) => updatePolicy({ id: policy.id, name })
                : undefined
            }
            action={
              canDelete && (
                <ConfirmDelete
                  entityType="Policy"
                  name={policy.name}
                  note={
                    "The groups lose the access this policy granted." +
                    (impliedSubjects
                      ? ` ${impliedSubjects} in a group still read the environment and filesystem named like it.${impliedGroupAccess.users ? " Users also use the encryption key named like it through the WrapKey / UnwrapKey API." : ""}`
                      : "") +
                    " This cannot be undone."
                  }
                  onConfirm={async () => deletePolicy({ id: policy.id })}
                  loading={deletePending}
                  iconOnly
                />
              )
            }
          />

          <PolicyMembersSection policy={policy} withBorder />

          <Section
            title="Effective Capabilities"
            icon={<ICONS.Policy size="1.2rem" />}
            withBorder
            description="What the policy grants: its roles' capabilities and its own, without those lacking a scope. The groups hold them over the scopes above."
          >
            <Stack gap="md" role="group" aria-label="Effective capabilities">
              <UnscopedAlert
                capabilities={state.unscoped}
                catalog={catalog.capabilities}
              />
              <LackedGrantsAlert subset={subset} update names={scopeNames} />
              <EffectiveCapabilities
                capabilities={policy.effective_capabilities}
                catalog={catalog.capabilities}
              />
              {/* Previewed from the catalogs: the roles take role:read. */}
              {grantsEdited && catalog.loaded && (
                <Stack gap="xs">
                  <Text fw={500}>After saving</Text>
                  <EffectiveCapabilities
                    capabilities={state.effective}
                    catalog={catalog.capabilities}
                  />
                </Stack>
              )}
            </Stack>
          </Section>

          <Config
            title="Config"
            icon={<ICONS.Config size="1.2rem" />}
            original={policy}
            update={update}
            setUpdate={setUpdate}
            // Only edited fields land in `update`, and the resolved
            // name lists have no field here, so the draft is a valid
            // UpdatePolicy body as is.
            onSave={async () => {
              // Core refuses a capability without its scope: the draft
              // stays for a fix.
              if (state.unscoped.length) {
                notifications.show({
                  message: `Pick the scope of ${state.unscoped.join(", ")} before saving.`,
                  color: "red",
                });
                throw new Error("Capabilities without a scope");
              }
              // Core refuses groups out of the client's reach too:
              // the picker offers its managed groups alone, which
              // still leaves none at all (or a kept draft's).
              const groups = update.groups ?? policy.groups;
              if (!reachesPolicy(access, "policy:update", { groups })) {
                notifications.show({
                  message:
                    "Pick the policy's groups among the groups you manage before saving. A policy of no group takes policy:update on every group.",
                  color: "red",
                });
                throw new Error("Groups out of reach");
              }
              // And it refuses granting what the client lacks (the
              // alert below names it).
              if (subset.lacks.length) {
                notifications.show({
                  message:
                    "Remove the grants you do not hold before saving. You can grant only what you hold.",
                  color: "red",
                });
                throw new Error("Grants beyond the client's");
              }
              await updatePolicy({ id: policy.id, ...update });
            }}
            disabled={!canUpdate}
            groups={{
              "": [
                {
                  label: "Enabled",
                  labelHidden: true,
                  fields: {
                    enabled: {
                      description:
                        "Disabled policies grant nothing. The configuration is kept, so it can be re-enabled later.",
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
                          "The users and devices in these groups gain the access below." +
                          // The switch shows with every group, or to
                          // turn every user off.
                          (groupsWithin === "all" || isScopeAll(groups)
                            ? " All users: every user, current and future."
                            : "")
                        }
                      >
                        <PolicyGroupsPicker
                          value={groups}
                          onChange={(groups) => set({ groups })}
                          disabled={!canUpdate}
                          // Only groups the client manages: Core
                          // refuses a policy of others.
                          within={groupsWithin}
                        />
                      </ConfigItem>
                    ),
                  },
                },
                {
                  label: "Roles",
                  labelHidden: true,
                  fields: {
                    roles: (roles, set) => (
                      <ConfigItem
                        label="Roles"
                        description="Named sets of capabilities. Each applies to the scopes below."
                      >
                        <RolePicker
                          value={roles}
                          onChange={(roles) => set({ roles })}
                          catalog={catalog}
                          // A role the catalog lacks shows by name.
                          names={policyRoleNames(policy)}
                          disabled={!canUpdate}
                          refusal={refusal}
                        />
                      </ConfigItem>
                    ),
                  },
                },
                {
                  label: "Capabilities",
                  labelHidden: true,
                  fields: {
                    capabilities: (capabilities, set) => (
                      <ConfigItem
                        label="Capabilities"
                        description="Single capabilities granted besides the roles'. Write does not imply read: a policy can create secrets it cannot read."
                      >
                        <CapabilityPicker
                          value={capabilities}
                          onChange={(capabilities) => set({ capabilities })}
                          roles={grants.roles}
                          catalog={catalog}
                          disabled={!canUpdate}
                          refusal={refusal}
                        />
                      </ConfigItem>
                    ),
                  },
                },
                ...SCOPE_FIELDS.map(scopeGroup),
              ],
            }}
          />

          <LogsSection lock={{ target: policy.id }} />
        </EntityPage>
      )}
    </PageGuard>
  );
}
