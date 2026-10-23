import CreateDraftPopover, {
  DraftFormHeader,
} from "@/components/create-draft-popover";
import {
  impliedGroupAccessSubjects,
  useImpliedGroupAccess,
  useInvalidate,
  useWrite,
} from "@/lib/hooks";
import { Button, Divider, Input, Stack, TextInput } from "@mantine/core";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import { Plus } from "lucide-react";
import { Types } from "cicada_client";
import {
  CapabilityChecklist,
  EffectiveCapabilities,
  grantRefusal,
  LackedGrantsAlert,
  PolicyGroupsPicker,
  RolePicker,
  SCOPE_DESCRIPTIONS,
  ScopePicker,
  UnscopedAlert,
  useEnvironmentTree,
  usePolicyCatalog,
} from "@/components/policy-grants";
import {
  policyGrantsState,
  policySubset,
  SCOPE_FIELDS,
} from "@/lib/capabilities";
import { labelError } from "@/lib/names";
import {
  managedGroups,
  reachesPolicy,
  useInvalidateMyAccess,
  useMyAccess,
} from "@/lib/access";

const EMPTY_DRAFT = {
  name: "",
  groups: [] as string[],
  roles: [] as string[],
  capabilities: [] as Types.Capability[],
  environments: [] as string[],
  filesystems: [] as string[],
  encryption_keys: [] as string[],
  providers: [] as string[],
  managed_groups: [] as string[],
  enabled: true,
};

type PolicyDraft = typeof EMPTY_DRAFT;

export default function CreatePolicy() {
  return (
    <CreateDraftPopover
      label="Create Policy"
      // v3: the provider and managed group scopes joined the
      // capability grants (v2), which replaced the read / write flags.
      draftKey="create-policy-draft-v3"
      emptyDraft={EMPTY_DRAFT}
    >
      {(props) => <CreatePolicyForm {...props} />}
    </CreateDraftPopover>
  );
}

function CreatePolicyForm({
  close,
  draft,
  setDraft,
}: {
  close: () => void;
  draft: PolicyDraft;
  setDraft: (draft: PolicyDraft) => void;
}) {
  const inv = useInvalidate();
  const invAccess = useInvalidateMyAccess();
  const impliedGroupAccess = useImpliedGroupAccess();
  const impliedSubjects = impliedGroupAccessSubjects(impliedGroupAccess);
  const catalog = usePolicyCatalog();
  const tree = useEnvironmentTree();
  // `policy:create` reaches the policies of its managed groups (an
  // admin's: every policy): the picker offers those groups alone.
  const access = useMyAccess();
  const groupsWithin = managedGroups(access, "policy:create");
  const { mutate, isPending } = useWrite("CreatePolicy", {
    onSuccess: ({}) => {
      notifications.show({
        message: "Created policy.",
        color: "green",
      });
      // The roles list the policies granting them.
      inv(["ListPolicies"], ["ListGroups"], ["ListRoles"], ["GetRole"]);
      invAccess();
      setDraft(EMPTY_DRAFT);
      close();
    },
  });
  const form = useForm({
    mode: "uncontrolled",
    // Drafts persisted before a field existed fill it from the
    // empty draft.
    initialValues: { ...EMPTY_DRAFT, ...draft },
    validate: {
      name: labelError,
    },
    onValuesChange: setDraft,
  });
  const clear = () => {
    form.setValues(EMPTY_DRAFT);
    form.resetDirty(EMPTY_DRAFT);
    setDraft(EMPTY_DRAFT);
  };

  // The groups and grants are read from `draft` (fed by
  // onValuesChange), not form.values: the form is uncontrolled, so
  // its values would not re-render the pickers, nor the scopes they
  // call for.
  const grants = { ...EMPTY_DRAFT, ...draft };
  const state = policyGrantsState(grants, catalog.roles, catalog.capabilities);
  // Core lets a client grant only what it holds, where it holds it:
  // the pickers offer that alone, and the rest holds the submit.
  const subset = policySubset(
    access,
    { ...grants, granted: state.granted },
    undefined,
    catalog.capabilities,
    tree,
  );
  const refusal = grantRefusal(catalog, subset);

  return (
    <Stack
      gap="md"
      onClick={(e) => e.stopPropagation()}
      renderRoot={(props) => (
        <form
          {...props}
          onSubmit={form.onSubmit((values) =>
            mutate({
              // The request's fields alone: a draft may carry more.
              name: values.name,
              enabled: values.enabled,
              groups: values.groups,
              roles: values.roles,
              capabilities: values.capabilities,
              environments: values.environments,
              filesystems: values.filesystems,
              encryption_keys: values.encryption_keys,
              providers: values.providers,
              managed_groups: values.managed_groups,
            }),
          )}
        />
      )}
    >
      <DraftFormHeader title="New Policy" onClear={clear} />
      <TextInput
        {...form.getInputProps("name")}
        autoFocus
        label="Name"
        description="Name this policy"
        placeholder="Enter name"
        key={form.key("name")}
      />
      <PolicyGroupsPicker
        value={grants.groups}
        onChange={(groups) => form.setFieldValue("groups", groups)}
        label="Groups"
        description={
          (groupsWithin === "all"
            ? "Select groups which gain access by this policy, or all users."
            : "Select groups which gain access by this policy, among the groups you manage.") +
          (impliedSubjects
            ? ` ${impliedSubjects} in a group already read the environment and filesystem named like it.${impliedGroupAccess.users ? " Users also use the encryption key named like it through the WrapKey / UnwrapKey API." : ""}`
            : "")
        }
        within={groupsWithin}
        withinPortal={false}
      />

      <Input.Wrapper
        labelElement="div"
        label="Roles"
        description="Named sets of capabilities. Each applies to the scopes picked below."
      >
        <Stack mt="xs">
          <RolePicker
            value={grants.roles}
            onChange={(roles) => form.setFieldValue("roles", roles)}
            catalog={catalog}
            refusal={refusal}
          />
        </Stack>
      </Input.Wrapper>

      <Input.Wrapper
        labelElement="div"
        label="Capabilities"
        description="Grant single capabilities besides the roles'. Write does not imply read: a policy can create secrets it cannot read."
      >
        <Stack mt="xs">
          <CapabilityChecklist
            value={grants.capabilities}
            onChange={(capabilities) =>
              form.setFieldValue("capabilities", capabilities)
            }
            roles={grants.roles}
            catalog={catalog}
            refusal={refusal}
          />
        </Stack>
      </Input.Wrapper>

      {SCOPE_FIELDS.filter((field) => state.shown[field]).map((field) => (
        <ScopePicker
          key={field}
          field={field}
          value={grants[field]}
          onChange={(scope) => form.setFieldValue(field, scope)}
          description={SCOPE_DESCRIPTIONS[field]}
          // Unknown until the catalogs are in.
          unused={catalog.loaded && !state.inUse[field]}
          withinPortal={false}
          subset={subset}
        />
      ))}

      <UnscopedAlert
        capabilities={state.unscoped}
        catalog={catalog.capabilities}
      />
      <LackedGrantsAlert subset={subset} />

      <Divider />
      <Input.Wrapper
        labelElement="div"
        label="Effective capabilities"
        description="What the policy grants: the roles' capabilities and the ones picked, without those lacking a scope."
      >
        <Stack mt="xs" role="group" aria-label="Effective capabilities">
          <EffectiveCapabilities
            capabilities={state.effective}
            catalog={catalog.capabilities}
          />
        </Stack>
      </Input.Wrapper>

      <Button
        leftSection={<Plus size="1rem" />}
        type="submit"
        loading={isPending}
        // Core refuses a policy out of the client's reach: one of no
        // group (the empty pick) short of every group, or groups a
        // kept draft holds past the managed ones. So it does one
        // granting what the client lacks.
        disabled={
          !form.isValid() ||
          state.unscoped.length > 0 ||
          !reachesPolicy(access, "policy:create", grants) ||
          subset.lacks.length > 0
        }
      >
        Create Policy
      </Button>
    </Stack>
  );
}
